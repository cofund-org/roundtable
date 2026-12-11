//! A Post-quantum table's wallet in the session: the P2MR wallet model
//! (`crate::wallet::p2mr_tracking`) over the formed table, its Electrum reads, and payment
//! proposals (`crate::wallet::p2mr_payment`) handed to the coordinator.
//!
//! The wallet lives the life a BDK table's wallet lives:
//!
//! - **Opened with the table.** [`SessionState::ensure_wallet`] opens the P2MR database
//!   (`wallet-v3-p2mr.sqlite3`) instead of a BDK wallet and adopts what it last read.
//! - **Refreshed on the same schedule.** The application's wallet jobs (refresh, poll, sync,
//!   recovery scan and chain refresh) read the chain for a Post-quantum table through
//!   [`relay_delivery::Context::p2mr_refresh`], report every position in use to the
//!   coordinator, and adopt the result under the same freshness transitions.
//! - **Projected into the same snapshot.** The balance, the transactions and the coins the
//!   coordinator resolves are the session's wallet facts and evidence; the table's proposals
//!   are its motions; the receive address is the member's. Its own facts are in
//!   [`BrowserTableSnapshot::post_quantum`].
//! - **Paid from the same send request.** A `PreparePayment` command on a Post-quantum table
//!   builds and proposes the payment ([`relay_delivery::Context::p2mr_propose`]): nothing is
//!   signed, and the proposal appears among the motions.
//! - **Approved and declined from the same review.** Opening a proposal gives the page its
//!   detail and a review that names the proposal ([`SessionState::p2mr_opening`]); the
//!   `Approve` and `Decline` commands on that review journal the user's consent or decline
//!   in the coordinator ([`relay_delivery::Context::p2mr_approve`],
//!   [`relay_delivery::Context::p2mr_decline`]). Signing continues in the member's
//!   background turns. Every chain read (an approval, a scheduled refresh) finalizes and
//!   broadcasts the open proposals with k signatures that the chain does not hold yet.
//!
//! The session lock is held only to read the table and to hand results to the coordinator:
//! chain reads run on their own database connection, with the lock released, as payment
//! chain reads do.

use super::*;
use crate::wallet::network_runtime::ExecutionToken;
use crate::wallet::p2mr_payment::{self, Coin, Context as PaymentContext, Recipient, SendRequest};
use crate::wallet::p2mr_tracking::{
    ChainFacts, ElectrumSource, Evidence, HistoryItem, P2mrTracker, P2mrWalletStore, Utxo,
    WALLET_STORE,
};
use bdk_wallet::bitcoin::KnownHrp;
use rand::SeedableRng;
use roundtable::app::observations::{PostQuantumNewKey, PostQuantumWallet};
use roundtable::table::member::{P2mrPaymentRequest, P2mrProposalStatus};
use roundtable::table::p2mr_devices::NewDevice;
use roundtable::table::p2mr_state::ProposalState;
use roundtable_core::spend_verification::script::p2mr::{P2mrOutput, P2mrTable};
use roundtable_p2mr::LaneStarts;

/// Electrum reads of one wallet refresh or payment must finish within this.
const CHAIN_READ_LIMIT: Duration = Duration::from_secs(30);
/// The wallet transactions a snapshot lists, as for BDK tables.
const RECENT_TRANSACTION_LIMIT: usize = 50;
/// The proposals a snapshot lists: open ones first, then the newest.
const MOTION_LIMIT: usize = 8;

/// One coin of a Post-quantum table, as the page lists it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct BrowserTableP2mrCoin {
    pub outpoint: String,
    pub value_sat: u64,
    pub address: String,
    /// 0 receive, 1 change.
    pub keychain: u8,
    pub lane: u8,
    pub position: u32,
    pub confirmations: u32,
}

/// One transaction of a Post-quantum table.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct BrowserTableP2mrTransaction {
    pub txid: String,
    pub height: Option<u32>,
    pub confirmations: u32,
    pub received_sat: u64,
    pub sent_sat: u64,
    pub fee_sat: Option<u64>,
}

/// A Post-quantum table's wallet as the page shows it.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct BrowserTableP2mrWallet {
    /// The table's one receive address (design §6.8).
    pub receive_address: String,
    /// Its position in lane 0's receive keychain: the newest position where a key changed.
    pub receive_position: u32,
    /// Confirmed and unspent: what a payment may spend.
    pub confirmed_sat: u64,
    /// Unspent outputs of transactions in the mempool.
    pub pending_sat: u64,
    pub total_sat: u64,
    /// The tip of the last chain read; `None` before the first.
    pub tip_height: Option<u32>,
    pub coins: Vec<BrowserTableP2mrCoin>,
    /// Newest first.
    pub transactions: Vec<BrowserTableP2mrTransaction>,
}

/// One payee of a Post-quantum payment.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserTableP2mrPayee {
    pub address: String,
    pub amount_sat: u64,
}

/// What a Post-quantum payment proposal did.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct BrowserTableP2mrProposal {
    pub txid: String,
    pub fee_sat: u64,
    pub fee_floor_sat: u64,
    /// Every signer stateful, and every signer stateless.
    pub expected_vsize: u64,
    pub worst_case_vsize: u64,
}

/// What this member decided about one Post-quantum proposal.
pub(super) struct P2mrDecision {
    /// Still open on this device.
    pub(super) open: bool,
    /// This member's consent is journaled.
    pub(super) approved: bool,
    /// This member declined it.
    pub(super) declined: bool,
    /// This member's signing is still in progress.
    pub(super) signing: bool,
}

/// What the session keeps of a Post-quantum wallet between reads of the chain.
#[derive(Default)]
pub(super) struct P2mrSession {
    /// The wallet was opened and adopted in this session.
    opened: bool,
    /// The chain as the last sync read it; `None` before the first read in this session.
    chain: Option<ChainFacts>,
    /// Proposals received but held until this device's wallet can review them.
    held: Vec<Txid>,
    /// Every listed proposal, closed ones included, for the proposals page. The snapshot's
    /// motions are only the current ones, as the proposal index's active page is.
    window: Vec<BrowserTableMotion>,
}

/// What the wallet needs from the formed table, read under the session lock.
struct Parts {
    table: P2mrTable,
    starts: Vec<Vec<LaneStarts>>,
    path: PathBuf,
    wallet_id: [u8; 32],
    hrp: KnownHrp,
    network: BrowserNetwork,
    my_slot: u8,
}

impl SessionState {
    fn p2mr_parts(&mut self) -> Result<Parts, BrowserError> {
        if self.context.wallet_kind != BrowserTableWalletKind::PostQuantum {
            return Err(invalid("this session is not a Post-quantum table"));
        }
        let table = self
            .member
            .p2mr_table()
            .cloned()
            .ok_or_else(|| invalid("wallet formation is incomplete"))?;
        let starts = self
            .member
            .p2mr_device_status()
            .map_err(core_error)?
            .accepted
            .into_iter()
            .map(|record| record.starts)
            .collect();
        let network = mobile_network(self.context.identity.network)?;
        Ok(Parts {
            table,
            starts,
            path: self.home.join(WALLET_STORE),
            wallet_id: self.context.identity.wallet_id,
            hrp: match network {
                BrowserNetwork::Regtest => KnownHrp::Regtest,
                _ => KnownHrp::Testnets,
            },
            network,
            my_slot: self.context.identity.my_slot,
        })
    }

    /// A formed Post-quantum table, whose wallet is this module's rather than BDK's.
    pub(super) fn p2mr_formed(&self) -> bool {
        self.context.wallet_kind == BrowserTableWalletKind::PostQuantum
            && self.member.p2mr_table().is_some()
    }

    /// Open a formed Post-quantum table's wallet once per session and adopt what it last
    /// read, as a BDK table's wallet is opened with the table. No network.
    pub(super) fn p2mr_ensure_open(&mut self) -> Result<(), BrowserError> {
        if self.p2mr.opened || !self.p2mr_formed() {
            return Ok(());
        }
        let parts = self.p2mr_parts()?;
        let tracker = open(&parts)?;
        self.p2mr_adopt(&tracker, parts.network, false)?;
        if let Some(completed) = self.wallet_facts.completed_at {
            let mut freshness = self
                .wallet_freshness
                .lock()
                .map_err(|_| invalid("wallet freshness unavailable"))?;
            if freshness.completed_at_seconds.is_none() {
                freshness.completed_at_seconds = Some(completed);
                freshness.state = BrowserTableWalletSyncState::Incomplete;
            }
        }
        Ok(())
    }

    /// Adopt what the wallet holds as the session's wallet facts (balance and transactions),
    /// its evidence (the coins the coordinator resolves in its turns) and the chain facts the
    /// payment statuses use, then project the table's proposals. `fresh`: just read.
    fn p2mr_adopt(
        &mut self,
        tracker: &P2mrTracker,
        network: BrowserNetwork,
        fresh: bool,
    ) -> Result<(), BrowserError> {
        let balance = tracker.balance().map_err(tracking_error)?;
        self.wallet_facts = WalletFacts {
            external_checksum: None,
            internal_checksum: None,
            confirmed: balance.confirmed_sat,
            pending: balance.pending_sat,
            transactions: tracker
                .recent_transactions(network.bitcoin(), RECENT_TRANSACTION_LIMIT)
                .map_err(tracking_error)?,
            completed_at: tracker.synced_at().map_err(tracking_error)?,
        };
        self.evidence = evidence_view(tracker.evidence().map_err(tracking_error)?);
        self.p2mr.chain = Some(tracker.chain_facts(fresh).map_err(tracking_error)?);
        self.p2mr.opened = true;
        self.revision = self.revision.saturating_add(1);
        let evidence = self.evidence.clone();
        let projected = self.project_motions(&evidence, &ColdChain);
        // Later projections, between reads, use these facts as no longer current: nothing
        // settles on them.
        self.p2mr.chain = self.p2mr.chain.take().map(ChainFacts::aged);
        projected
    }

    /// The table's proposals as motions, from the coordinator's statuses against the chain
    /// as the wallet last read it: open ones first, then the newest, at most
    /// [`MOTION_LIMIT`].
    pub(super) fn p2mr_project_motions(&mut self) -> Result<(), BrowserError> {
        let chain = self.p2mr.chain.clone().unwrap_or_default();
        let read_only = self
            .member
            .p2mr_device_status()
            .map_err(core_error)?
            .read_only;
        let mut statuses = self
            .member
            .p2mr_proposal_statuses(&chain, self.execution_now)
            .map_err(core_error)?;
        statuses.sort_by(|a, b| {
            (b.state == ProposalState::Open)
                .cmp(&(a.state == ProposalState::Open))
                .then_with(|| b.admitted_at.cmp(&a.admitted_at))
                .then_with(|| a.txid.cmp(&b.txid))
        });
        statuses.truncate(MOTION_LIMIT);
        for status in &statuses {
            let complete =
                status.broadcast || status.signers.len() >= usize::from(status.threshold);
            if status.state == ProposalState::Open && complete {
                self.note_p2mr_sent(status.txid);
            }
        }
        let network = mobile_network(self.context.identity.network)?.bitcoin();
        let evidence = self.evidence.clone();
        let mut motions = Vec::with_capacity(statuses.len());
        for status in statuses {
            let payment = self
                .member
                .p2mr_review(&evidence, &status.txid)
                .ok()
                .map(|review| p2mr_payment_facts(&status.txid, &review, network));
            motions.push(p2mr_motion(
                status,
                payment,
                &chain,
                self.context.identity.my_slot,
                read_only,
            ));
        }
        // Held proposals are shown as arrived, their details pending this device's wallet
        // read, which the host is asked for (`wallet_look_wanted`).
        let held = self.member.p2mr_held_proposals().map_err(core_error)?;
        self.p2mr.held = held.iter().map(|(txid, ..)| *txid).collect();
        let threshold = self
            .member
            .p2mr_table()
            .map(|table| u32::from(table.threshold()))
            .unwrap_or(0);
        for (txid, proposer, _) in held.into_iter().rev() {
            if motions.len() >= MOTION_LIMIT {
                break;
            }
            motions.insert(
                0,
                p2mr_held_motion(txid, proposer, self.context.identity.my_slot, threshold),
            );
        }
        self.motions = motions
            .iter()
            .filter(|m| p2mr_current(m))
            .cloned()
            .collect();
        self.p2mr.window = motions;
        Ok(())
    }

    /// The wallet page's proposal overview from this table's motions: the current ones (open,
    /// held or sent but not yet confirmed) and those waiting for this member's review. Without
    /// it the page lists no proposal card, and one appears only while it is opened.
    pub(super) fn p2mr_overview(&self) -> BrowserTableProposalOverview {
        let current: Vec<&BrowserTableMotion> =
            self.motions.iter().filter(|m| p2mr_current(m)).collect();
        let attention: Vec<BrowserTableMotion> = current
            .iter()
            .filter(|motion| motion.needs_review)
            .take(8)
            .map(|motion| (*motion).clone())
            .collect();
        let needs_review = current.iter().filter(|motion| motion.needs_review).count() as u32;
        BrowserTableProposalOverview {
            total_current: current.len() as u32,
            needs_review,
            needs_resume: 0,
            needs_attention: needs_review,
            attention,
            revision: self.revision,
            backfill_pending: false,
            notices: BrowserTableProposalNotices {
                unread: 0,
                high_water: 0,
                details: Vec::new(),
            },
        }
    }

    /// The other current proposals that spend any coin `id` spends: the page's "competing
    /// payments", which a member acknowledges before approving. Only one of them can confirm.
    /// The fingerprint binds that acknowledgement to exactly this set.
    fn p2mr_overlaps(
        &mut self,
        id: &Txid,
    ) -> Result<(Vec<BrowserTableMotion>, Option<String>), BrowserError> {
        let mine: std::collections::BTreeSet<OutPoint> = self
            .member
            .p2mr_proposal_inputs(id)
            .map_err(core_error)?
            .into_iter()
            .collect();
        let candidates: Vec<BrowserTableMotion> = self
            .p2mr
            .window
            .iter()
            .filter(|motion| p2mr_current(motion) && motion.txid != id.to_string())
            .cloned()
            .collect();
        let mut overlaps = Vec::new();
        for motion in candidates {
            let Ok(other) = parse_txid(&motion.txid) else {
                continue;
            };
            let inputs = self
                .member
                .p2mr_proposal_inputs(&other)
                .map_err(core_error)?;
            if inputs.iter().any(|outpoint| mine.contains(outpoint)) {
                overlaps.push(motion);
            }
        }
        if overlaps.is_empty() {
            return Ok((overlaps, None));
        }
        let mut ids: Vec<[u8; 32]> = overlaps
            .iter()
            .filter_map(|motion| parse_txid(&motion.txid).ok())
            .map(|txid| txid.to_byte_array())
            .collect();
        ids.sort_unstable();
        let mut engine = sha256::Hash::engine();
        engine.input(b"roundtable/p2mr-overlaps/v1");
        engine.input(&id.to_byte_array());
        for other in &ids {
            engine.input(other);
        }
        let fingerprint = hex(&sha256::Hash::from_engine(engine).to_byte_array());
        Ok((overlaps, Some(fingerprint)))
    }

    /// The held proposals the host should look at the wallet for, once each.
    pub(super) fn p2mr_wallet_look_wanted(&self) -> Vec<String> {
        self.p2mr.held.iter().map(Txid::to_string).collect()
    }

    /// What this member decided about a Post-quantum proposal, from the coordinator's own
    /// database: for reconciling an approval or decline after an interruption. `None` for a
    /// proposal this device does not hold.
    pub(super) fn p2mr_decision(
        &mut self,
        txid: &Txid,
    ) -> Result<Option<P2mrDecision>, BrowserError> {
        let chain = self.p2mr.chain.clone().unwrap_or_default();
        let now = self.execution_now;
        Ok(self
            .member
            .p2mr_proposal_statuses(&chain, now)
            .map_err(core_error)?
            .into_iter()
            .find(|status| status.txid == *txid)
            .map(|status| P2mrDecision {
                open: status.state == ProposalState::Open,
                approved: status.approved,
                declined: status.state == ProposalState::Declined,
                signing: status.signing,
            }))
    }

    /// The table's proposals as the payments page's one window: the motions the snapshot
    /// lists (open ones first, then the newest), with nothing before or after them.
    pub(super) fn p2mr_window(&self) -> BrowserTableProposalWindow {
        let cursors: Vec<String> = (1..=self.p2mr.window.len())
            .map(|n| format!("p1:{n}"))
            .collect();
        BrowserTableProposalWindow {
            motions: self.p2mr.window.clone(),
            first_cursor: cursors.first().cloned(),
            last_cursor: cursors.last().cloned(),
            row_cursors: cursors,
            has_previous: false,
            has_next: false,
            revision: self.revision,
        }
    }

    /// The snapshot's Post-quantum facts; `None` for other kinds and before formation.
    pub(super) fn p2mr_projection(&mut self) -> Option<PostQuantumWallet> {
        if !self.p2mr_formed() {
            return None;
        }
        let status = self.member.p2mr_device_status().ok()?;
        // The receive address is at the newest position where a key changed (design §6.8).
        let moved = status
            .accepted
            .iter()
            .filter_map(|record| {
                record
                    .starts
                    .first()
                    .map(|lane| (lane.receive, record.seat))
            })
            .filter(|(position, _)| *position > 0)
            .max_by_key(|(position, _)| *position);
        let mut compromised: Vec<u32> = status
            .compromised
            .iter()
            .map(|(seat, _)| u32::from(*seat))
            .collect();
        compromised.dedup();
        Some(PostQuantumWallet {
            receive_position: moved.map_or(0, |(position, _)| position),
            receive_moved_by: moved.map(|(_, seat)| u32::from(seat)),
            signs_statefully: self.member.p2mr_signs_statefully().unwrap_or(false),
            new_key: status.record_wanted.map(|reason| match reason {
                NewDevice::Restore => PostQuantumNewKey::Restore,
                NewDevice::Rollback => PostQuantumNewKey::Rollback,
                NewDevice::Exhaustion => PostQuantumNewKey::Exhaustion,
            }),
            read_only: status.read_only,
            sweep_wanted: status.sweep_wanted,
            compromised_seats: compromised,
        })
    }
}

/// The wallet's coins and scripts as the session's evidence.
fn evidence_view(evidence: Evidence) -> LocalWalletView {
    LocalWalletView {
        inputs: Arc::new(
            evidence
                .coins
                .into_iter()
                .map(|coin| (coin.outpoint, coin))
                .collect(),
        ),
        outputs: Arc::new(
            evidence
                .scripts
                .into_iter()
                .map(|(script, keychain, position)| (script, (keychain, position)))
                .collect(),
        ),
        requested: Arc::default(),
    }
}

/// A reviewed proposal's public payment facts.
fn p2mr_payment_facts(
    txid: &Txid,
    review: &roundtable_core::spend_verification::script::p2mr::P2mrPaymentReview,
    network: bitcoin::Network,
) -> BrowserTablePayment {
    let tx = review.transaction();
    let mut amount = 0u64;
    let mut change = 0u64;
    let mut recipient = None;
    for output in review.outputs() {
        let value = output.txout().value.to_sat();
        match output.kind() {
            P2mrOutput::Change(_) => change = change.saturating_add(value),
            P2mrOutput::Recipient(_) => {
                amount = amount.saturating_add(value);
                recipient.get_or_insert_with(|| {
                    Address::from_script(&output.txout().script_pubkey, network)
                        .map(|address| address.to_string())
                        .unwrap_or_default()
                });
            }
        }
    }
    let fee = review.fee_sat();
    BrowserTablePayment {
        txid: txid.to_string(),
        recipient: recipient.unwrap_or_default(),
        amount_sat: amount,
        fee_sat: fee,
        total_input_sat: review
            .prevouts()
            .iter()
            .map(|prevout| prevout.value.to_sat())
            .sum(),
        change_sat: change,
        // Every signer stateless is the largest the transaction can be; every signer
        // stateful the smallest, so the highest fee rate.
        maximum_finalized_vbytes: review.worst_case_weight_wu().div_ceil(4),
        maximum_fee_rate_sat_per_kwu: fee
            .saturating_mul(1_000)
            .checked_div(review.stateful_weight_wu())
            .unwrap_or(0),
        explicitly_rbf: tx.is_explicitly_rbf(),
        absolute_lock_time: tx.lock_time.to_consensus_u32(),
        self_transfer_sat: None,
    }
}

/// One proposal as the payments page lists every table's.
fn p2mr_motion(
    status: P2mrProposalStatus,
    payment: Option<BrowserTablePayment>,
    chain: &ChainFacts,
    my_slot: u8,
    read_only: bool,
) -> BrowserTableMotion {
    let confirmations = chain.observe(&status.txid).confirmations;
    let open = status.state == ProposalState::Open;
    let finalizable = status.signers.len() >= usize::from(status.threshold);
    let phase = match status.state {
        ProposalState::Open if confirmations > 0 => BrowserTableMotionPhase::Confirmed,
        ProposalState::Open if status.broadcast => BrowserTableMotionPhase::Broadcast,
        ProposalState::Open if finalizable => BrowserTableMotionPhase::Finalizing,
        ProposalState::Open if !status.approved => BrowserTableMotionPhase::ReviewRequired,
        ProposalState::Open => BrowserTableMotionPhase::WaitingForOthers,
        ProposalState::Settled => BrowserTableMotionPhase::Confirmed,
        ProposalState::Conflicted => BrowserTableMotionPhase::InputAlreadySpent,
        ProposalState::Expired => BrowserTableMotionPhase::CannotComplete,
        ProposalState::Declined => BrowserTableMotionPhase::DeclinedHere,
    };
    let header = roundtable::motion::header::Header {
        txid: status.txid,
        memo: status.memo.clone(),
        proposer_slot: status.proposer,
        replaces: None,
    };
    BrowserTableMotion {
        txid: status.txid.to_string(),
        header_sha256: header_digest(&header),
        details: if payment.is_some() {
            BrowserTablePaymentDetails::Available
        } else {
            BrowserTablePaymentDetails::AwaitingEvidence
        },
        can_sign: open && !status.approved && !read_only && payment.is_some(),
        payment,
        proposed_by_me: status.proposer == my_slot,
        // An approval is journaled before its signing exchange runs over the table's relays
        // (and resumed after an interruption), so while it runs the proposal already counts
        // as this device's: it waits for the table, not for a signing authority.
        signed_by_me: status.signers.contains(&my_slot) || (open && status.approved),
        signatures: status.signers.len() as u32,
        threshold: u32::from(status.threshold),
        nonce_seats: 0,
        partial_seats: 0,
        phase,
        confirmations,
        incarnation: 0,
        needs_review: phase == BrowserTableMotionPhase::ReviewRequired,
        needs_resume: false,
        is_private_draft: false,
        proposer_slot: Some(u32::from(status.proposer)),
        dismissed_new_activity: false,
        musig2: None,
        frost: None,
        tally: None,
    }
}

/// A proposal still in play: open, held or sent but not yet confirmed.
fn p2mr_current(motion: &BrowserTableMotion) -> bool {
    matches!(
        motion.phase,
        BrowserTableMotionPhase::ReviewRequired
            | BrowserTableMotionPhase::WaitingForOthers
            | BrowserTableMotionPhase::Finalizing
            | BrowserTableMotionPhase::Broadcast
            | BrowserTableMotionPhase::Unknown
    )
}

/// A proposal this device received but cannot review yet: listed, with no payment details,
/// nothing to sign and nothing it asks of the member, until its wallet read settles it.
fn p2mr_held_motion(txid: Txid, proposer: u8, my_slot: u8, threshold: u32) -> BrowserTableMotion {
    let header = roundtable::motion::header::Header {
        txid,
        memo: String::new(),
        proposer_slot: proposer,
        replaces: None,
    };
    BrowserTableMotion {
        txid: txid.to_string(),
        header_sha256: header_digest(&header),
        details: BrowserTablePaymentDetails::AwaitingEvidence,
        can_sign: false,
        payment: None,
        proposed_by_me: proposer == my_slot,
        signed_by_me: false,
        signatures: 0,
        threshold,
        nonce_seats: 0,
        partial_seats: 0,
        phase: BrowserTableMotionPhase::Unknown,
        confirmations: 0,
        incarnation: 0,
        needs_review: false,
        needs_resume: false,
        is_private_draft: false,
        proposer_slot: Some(u32::from(proposer)),
        dismissed_new_activity: false,
        musig2: None,
        frost: None,
        tally: None,
    }
}

fn tracking_error(error: crate::wallet::p2mr_tracking::TrackingError) -> BrowserError {
    use crate::wallet::p2mr_tracking::TrackingError;
    match error {
        TrackingError::Source(details) => BrowserError::electrum(details),
        TrackingError::Store(details) => BrowserError::database(details),
        TrackingError::Limit => invalid("the Post-quantum wallet exceeds its scan bounds"),
        TrackingError::Table | TrackingError::File => {
            invalid("the Post-quantum wallet does not match its table")
        }
    }
}

/// A chain read that failed: the lease's own deadline or cancellation if that is what stopped
/// it, and otherwise a deferral the host retries. A timed-out or dropped Electrum call is
/// temporary, as the descriptor scan treats it; it must never stop the table.
fn chain_read_error(
    client: &crate::wallet::electrum_transport::ElectrumLease,
    error: crate::wallet::p2mr_tracking::TrackingError,
) -> BrowserError {
    use crate::wallet::p2mr_tracking::TrackingError;
    match error {
        TrackingError::Source(details) => match client.check() {
            Err(stopped) => connect_error(stopped),
            Ok(()) => BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: format!(
                    "the Post-quantum chain read was interrupted ({details}); it is retried"
                ),
            },
        },
        other => tracking_error(other),
    }
}

/// An Electrum connection that could not be opened or that died under a read (a timed-out or
/// refused dial, handshake or chain check, or a lease whose connection was retired): temporary,
/// and deferred for the host to retry. A deadline, cancellation or any other failure keeps its
/// own meaning.
fn connect_error(error: BrowserError) -> BrowserError {
    match error {
        BrowserError::Electrum { details } => BrowserError::Execution {
            status: crate::wallet::BrowserExecutionStatus::Deferred,
            details: format!(
                "the Electrum connection could not be opened ({details}); it is retried"
            ),
        },
        other => other,
    }
}

/// Read the table's addresses again on `client` after a broadcast, so the wallet lists it.
fn resync(
    tracker: &mut P2mrTracker,
    client: &crate::wallet::electrum_transport::ElectrumLease,
) -> Result<(), BrowserError> {
    let mut source = ElectrumSource::new(client);
    tracker
        .sync(&mut source)
        .map_err(|error| chain_read_error(client, error))?;
    drop(source);
    client.check().map_err(connect_error)?;
    tracker
        .note_synced(WallClock.now_unix())
        .map_err(tracking_error)
}

fn open(parts: &Parts) -> Result<P2mrTracker, BrowserError> {
    let store = P2mrWalletStore::open(&parts.path, parts.wallet_id).map_err(tracking_error)?;
    P2mrTracker::new(parts.table.clone(), parts.starts.clone(), store).map_err(tracking_error)
}

fn view(tracker: &P2mrTracker, hrp: KnownHrp) -> Result<BrowserTableP2mrWallet, BrowserError> {
    let tip = tracker.tip().map_err(tracking_error)?;
    let balance = tracker.balance().map_err(tracking_error)?;
    let receive = tracker.receive_address().map_err(tracking_error)?;
    let network = if hrp == KnownHrp::Regtest {
        bitcoin::Network::Regtest
    } else {
        bitcoin::Network::Signet
    };
    let coin = |utxo: Utxo| BrowserTableP2mrCoin {
        outpoint: utxo.outpoint.to_string(),
        value_sat: utxo.txout.value.to_sat(),
        address: Address::from_script(&utxo.txout.script_pubkey, network)
            .map(|address| address.to_string())
            .unwrap_or_default(),
        keychain: utxo.at.keychain.code(),
        lane: utxo.at.lane,
        position: utxo.at.position,
        confirmations: utxo.confirmations(tip.unwrap_or(0)),
    };
    let transaction = |item: HistoryItem| BrowserTableP2mrTransaction {
        txid: item.txid.to_string(),
        height: item.height,
        confirmations: item.confirmations,
        received_sat: item.received_sat,
        sent_sat: item.sent_sat,
        fee_sat: item.fee_sat,
    };
    Ok(BrowserTableP2mrWallet {
        receive_address: receive.address(hrp).to_string(),
        receive_position: tracker.receive_coordinates().position,
        confirmed_sat: balance.confirmed_sat,
        pending_sat: balance.pending_sat,
        total_sat: balance.total_sat,
        tip_height: tip,
        coins: tracker
            .utxos()
            .map_err(tracking_error)?
            .into_iter()
            .map(coin)
            .collect(),
        transactions: tracker
            .history()
            .map_err(tracking_error)?
            .into_iter()
            .map(transaction)
            .collect(),
    })
}

/// The coordinator's chain for a proposal: only the live minimum fee rate is read.
struct ProposalChain {
    tip: u32,
    minimum: u64,
}

impl ChainView for ProposalChain {
    fn observe(&self, _txid: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: self.tip,
            confirmations: 0,
            spender: None,
            spender_confirmations: None,
            is_fresh: false,
        }
    }
    fn broadcast(&self, _transaction: &Transaction) -> BroadcastOutcome {
        BroadcastOutcome::Unknown
    }
    fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        self.minimum
    }
}

/// The bound of one chain read: the caller's, and at most [`CHAIN_READ_LIMIT`].
fn read_deadline(until: NativeDeadline) -> Result<NativeDeadline, BrowserError> {
    Ok(until.intersect(
        NativeDeadline::after(CHAIN_READ_LIMIT)
            .map_err(|_| crate::wallet::network_runtime::ExecutionError::Deadline)?,
    ))
}

impl relay_delivery::Context {
    fn p2mr_read_parts(&self) -> Result<Parts, BrowserError> {
        self.lock()?.p2mr_parts()
    }

    /// An Electrum lease for a Post-quantum chain read; one that cannot be opened is deferred
    /// (see [`connect_error`]), never a failure that stops the table.
    fn p2mr_client(
        &self,
        endpoint: &str,
        network: BrowserNetwork,
        deadline: NativeDeadline,
        token: &ExecutionToken,
    ) -> Result<crate::wallet::electrum_transport::ElectrumLease, BrowserError> {
        self.backend_client_until(endpoint, network, deadline, token)
            .map_err(connect_error)
    }

    /// The scheduled wallet refresh of a Post-quantum table: read the chain for the table's
    /// addresses (gap limit 20 per lane and keychain, both candidate scripts from each device
    /// record's start; Electrum's history includes the mempool), tell the coordinator every
    /// position in use (so a new device record starts its key beyond them, and a restored
    /// seat may announce its new key), and adopt the result. The wallet's freshness goes
    /// through the same transitions as a BDK scan's.
    pub(super) fn p2mr_refresh(
        &self,
        electrum_endpoint: &str,
        token: &ExecutionToken,
        until: NativeDeadline,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        let (parts, freshness) = {
            let mut state = self.lock()?;
            (state.p2mr_parts()?, state.wallet_freshness.clone())
        };
        let network_epoch = crate::wallet::electrum_transport::network_epoch();
        let ticket = freshness
            .lock()
            .map_err(|_| invalid("wallet freshness unavailable"))?
            .started(token, network_epoch)?;
        let result = (|| {
            let client = self.p2mr_client(
                electrum_endpoint,
                parts.network,
                read_deadline(until)?,
                token,
            )?;
            let mut tracker = open(&parts)?;
            let mut source = ElectrumSource::new(&client);
            let report = tracker
                .sync(&mut source)
                .map_err(|error| chain_read_error(&client, error))?;
            client.check().map_err(connect_error)?;
            // Proposals arriving later are admitted, and held ones shown, at this minimum.
            let minimum = source.minimum_fee_rate_sat_per_kvb();
            drop(source);
            let now = WallClock.now_unix();
            tracker.note_synced(now).map_err(tracking_error)?;
            token.check()?;
            let chain = LiveChain {
                facts: tracker.chain_facts(true).map_err(tracking_error)?,
                minimum: None,
                client: &client,
            };
            let mut state = self.lock()?;
            state
                .member
                .p2mr_note_used_positions(&report.used)
                .map_err(core_error)?;
            state
                .member
                .p2mr_note_minimum_fee_rate(minimum)
                .map_err(core_error)?;
            // Proposals with every signature they need are sent from the read that finds them.
            let sent = state.p2mr_broadcast_due(&tracker, &chain, now)?;
            drop(chain);
            if !sent.is_empty() {
                // Read again, so the wallet lists what was just sent.
                drop(state);
                let _ = resync(&mut tracker, &client);
                state = self.lock()?;
            }
            drop(client);
            state.p2mr_adopt(&tracker, parts.network, true)?;
            state.execution_snapshot()
        })();
        if let Ok(mut freshness) = freshness.lock() {
            freshness.finished(token, ticket, result.as_ref().err());
        }
        result
    }

    /// Build a payment from confirmed coins (fresh from the chain) with change at a fresh
    /// position in this member's change lane, and propose it to the table. Nothing is signed.
    pub(super) fn p2mr_propose(
        &self,
        electrum_endpoint: &str,
        payees: Vec<BrowserTableP2mrPayee>,
        fee_rate_sat_per_vb: u64,
        memo: String,
        token: &ExecutionToken,
        until: NativeDeadline,
        now: u64,
    ) -> Result<BrowserTableP2mrProposal, BrowserError> {
        let parts = self.p2mr_read_parts()?;
        let network = parts.network.bitcoin();
        let mut recipients = Vec::with_capacity(payees.len());
        for payee in payees {
            let address = Address::from_str(&payee.address)
                .map_err(|_| invalid("a payee address is malformed"))?
                .require_network(network)
                .map_err(|_| invalid("a payee address is for another network"))?;
            recipients.push(Recipient {
                script: address.script_pubkey(),
                amount_sat: payee.amount_sat,
            });
        }
        let fee_rate_sat_per_kvb = fee_rate_sat_per_vb
            .checked_mul(1000)
            .ok_or_else(|| invalid("the fee rate is out of range"))?;

        let client = self.p2mr_client(
            electrum_endpoint,
            parts.network,
            read_deadline(until)?,
            token,
        )?;
        let mut tracker = open(&parts)?;
        let mut source = ElectrumSource::new(&client);
        let report = tracker
            .sync(&mut source)
            .map_err(|error| chain_read_error(&client, error))?;
        // The coins were read on a current connection; the fee answers are best effort, and
        // the default relay minimum stands in for a server that gives none.
        client.check().map_err(connect_error)?;
        let minimum = source.minimum_fee_rate_sat_per_kvb();
        drop(source);
        drop(client);
        tracker
            .note_synced(WallClock.now_unix())
            .map_err(tracking_error)?;

        // Confirmed coins that nothing spends, in a block or in the mempool.
        let coins: Vec<Coin> = tracker
            .utxos()
            .map_err(tracking_error)?
            .into_iter()
            .map(|utxo| Coin {
                confirmations: utxo.confirmations(report.tip),
                outpoint: utxo.outpoint,
                txout: utxo.txout,
                at: utxo.at,
            })
            .collect();
        let change_at = tracker.next_change(parts.my_slot).map_err(tracking_error)?;
        let change_script = tracker
            .table()
            .address(change_at)
            .map_err(|_| invalid("the change address cannot be derived"))?
            .script_pubkey();
        let mut seed = [0u8; 32];
        roundtable::entropy::fill(&mut seed)
            .map_err(|_| invalid("system entropy is unavailable"))?;
        let mut rng = rand::rngs::StdRng::from_seed(seed);
        let context = PaymentContext {
            threshold: parts.table.threshold(),
            members: parts.table.members(),
            minimum_fee_rate_sat_per_kvb: minimum,
            height: report.tip,
        };
        let send = SendRequest {
            recipients,
            fee_rate_sat_per_kvb,
        };
        // Coins another open proposal spends are left out while the rest can pay: two open
        // proposals on one coin compete, and only one of them can ever confirm. Only when the
        // rest cannot pay is the payment built from every coin, and members are then shown
        // the competing payments before they approve.
        let reserved = self
            .lock()?
            .member
            .p2mr_reserved_outpoints()
            .map_err(core_error)?;
        let free: Vec<Coin> = coins
            .iter()
            .filter(|coin| !reserved.contains(&coin.outpoint))
            .cloned()
            .collect();
        let from_free = if free.len() < coins.len() {
            p2mr_payment::build(context, &free, &send, change_at, &change_script, &mut rng).ok()
        } else {
            None
        };
        let built = match from_free {
            Some(built) => built,
            None => {
                p2mr_payment::build(context, &coins, &send, change_at, &change_script, &mut rng)
                    .map_err(|error| invalid(&error.to_string()))?
            }
        };

        let request = P2mrPaymentRequest {
            transaction: built.transaction.clone(),
            inputs: built.inputs.clone(),
            change: built.change.clone(),
        };
        let chain = ProposalChain {
            tip: report.tip,
            minimum,
        };
        token.check()?;
        let txid = {
            let mut state = self.lock()?;
            state
                .member
                .p2mr_note_used_positions(&report.used)
                .map_err(core_error)?;
            let txid = state
                .member
                .p2mr_propose(&tracker, &chain, &request, &memo, now)
                .map_err(core_error)?;
            state.p2mr_adopt(&tracker, parts.network, true)?;
            txid
        };
        // The next proposal takes a fresh change position.
        for (_, at) in &built.change {
            tracker.reserve_change(*at, &txid).map_err(tracking_error)?;
        }
        Ok(BrowserTableP2mrProposal {
            txid: txid.to_string(),
            fee_sat: built.fee_sat,
            fee_floor_sat: built.fee_floor_sat,
            expected_vsize: built.expected_weight_wu.div_ceil(4),
            worst_case_vsize: built.worst_case_weight_wu.div_ceil(4),
        })
    }
}

/// The chain of an approval or a scheduled refresh: what a sync read just now, the live
/// minimum fee rate when it was read, and the Electrum connection that sends a finalized
/// transaction and reads back the backend's copy.
struct LiveChain<'a, C> {
    facts: ChainFacts,
    minimum: Option<u64>,
    client: &'a C,
}

impl<C: ElectrumApi> ChainView for LiveChain<'_, C> {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        self.facts.observe(txid)
    }
    fn observe_inputs(&self, txid: &Txid, outpoints: &[OutPoint]) -> ChainSnapshot {
        self.facts.observe_inputs(txid, outpoints)
    }
    fn inputs_actionable(&self, outpoints: &[OutPoint]) -> bool {
        self.facts.inputs_actionable(outpoints)
    }
    fn broadcast(&self, transaction: &Transaction) -> BroadcastOutcome {
        match self.client.transaction_broadcast(transaction) {
            Ok(txid) if txid == transaction.compute_txid() => BroadcastOutcome::Accepted,
            Ok(_) => BroadcastOutcome::Unknown,
            Err(error) => crate::wallet::electrum_diagnostics::classify_broadcast_error(&error),
        }
    }
    fn minimum_fee_rate_sat_per_kvb(&self) -> u64 {
        // Nothing is approved without the live minimum: a refresh only broadcasts.
        self.minimum.unwrap_or(u64::MAX)
    }
    fn transaction(&self, txid: &Txid) -> Option<Transaction> {
        self.client.transaction_get(txid).ok()
    }
}

/// The review commitment of a Post-quantum proposal: what the page's authority fingerprint
/// and the command's request bind to. The txid commits to the whole unsigned transaction.
fn p2mr_review_commitment(status: &P2mrProposalStatus) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    engine.input(b"roundtable/p2mr-review/v1");
    engine.input(&status.txid.to_byte_array());
    engine.input(&[status.proposer]);
    engine.input(status.memo.as_bytes());
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// Mark the command invoked in its journal before the coordinator changes anything, as every
/// approval and decline does. The session lock is held, so the journal is only tried.
fn mark_invoked(
    state: &SessionState,
    command: command_outcomes::RecordedCommand,
    token: &ExecutionToken,
) -> Result<crate::wallet::network_runtime::ExecutionPermit, BrowserError> {
    let permit = token.begin()?;
    let mut holder = state
        .command_store
        .try_lock()
        .map_err(|error| match error {
            std::sync::TryLockError::WouldBlock => BrowserError::Execution {
                status: crate::wallet::BrowserExecutionStatus::Deferred,
                details: "command outcome storage is in use".into(),
            },
            std::sync::TryLockError::Poisoned(_) => {
                BrowserError::internal("command outcome storage is unavailable")
            }
        })?;
    command.mark_invoked(&mut holder, token)?;
    Ok(permit)
}

impl SessionState {
    /// Finalize and broadcast every open proposal with k signatures that `chain` does not
    /// hold. Each attempt is recorded before it is sent; one that fails is tried again from
    /// the next chain read. Returns the proposals sent.
    fn p2mr_broadcast_due<C: ElectrumApi>(
        &mut self,
        tracker: &P2mrTracker,
        chain: &LiveChain<'_, C>,
        now: u64,
    ) -> Result<Vec<Txid>, BrowserError> {
        let statuses = self
            .member
            .p2mr_proposal_statuses(chain, now)
            .map_err(core_error)?;
        let mut sent = Vec::new();
        for txid in crate::wallet::p2mr_tracking::broadcast_due(&statuses, &chain.facts) {
            match self.member.p2mr_broadcast(tracker, chain, &txid) {
                Ok(_) => sent.push(txid),
                // A storage failure stops; anything else waits for the next read.
                Err(error @ roundtable::table::member::SpendError::Store(_)) => {
                    return Err(core_error(error))
                }
                Err(_) => {}
            }
        }
        if !sent.is_empty() {
            self.revision = self.revision.saturating_add(1);
        }
        Ok(sent)
    }

    /// Open a Post-quantum proposal for the page: its detail and, while it is open and
    /// reviews against this device's coins, a review naming it that `Approve` and `Decline`
    /// act on. There is no BDK review: the coordinator reviews the proposal again from its
    /// own database when the user approves.
    pub(super) fn p2mr_opening(
        &mut self,
        txid: &str,
        now: u64,
    ) -> Result<BrowserTableProposalOpening, BrowserError> {
        let id = parse_txid(txid)?;
        let chain = self.p2mr.chain.clone().unwrap_or_default();
        let read_only = self
            .member
            .p2mr_device_status()
            .map_err(core_error)?
            .read_only;
        let status = self
            .member
            .p2mr_proposal_statuses(&chain, now)
            .map_err(core_error)?
            .into_iter()
            .find(|status| status.txid == id)
            .ok_or_else(|| invalid("proposal is unavailable"))?;
        self.execution_now = now;
        if status.state == ProposalState::Settled {
            return Ok(BrowserTableProposalOpening {
                txid: txid.into(),
                settled: true,
                detail: None,
                review: None,
                needs_wallet_refresh: false,
            });
        }
        let network = mobile_network(self.context.identity.network)?.bitcoin();
        let evidence = self.evidence.clone();
        let payment = self
            .member
            .p2mr_review(&evidence, &id)
            .ok()
            .map(|review| p2mr_payment_facts(&id, &review, network));
        let open = status.state == ProposalState::Open;
        let (overlaps, overlap_fingerprint) = if open {
            self.p2mr_overlaps(&id)?
        } else {
            (Vec::new(), None)
        };
        let commitment = p2mr_review_commitment(&status);
        let (signers, approved) = (status.signers.clone(), status.approved);
        let motion = p2mr_motion(
            status,
            payment.clone(),
            &chain,
            self.context.identity.my_slot,
            read_only,
        );
        let detail = BrowserTableProposalDetail {
            incarnation: 0,
            lifecycle_generation: 0,
            authority_fingerprint: if payment.is_some() {
                hex(&commitment)
            } else {
                String::new()
            },
            member_decisions: (0..self.context.identity.members as u8)
                .map(|slot| BrowserTableProposalMemberDecision {
                    slot: u32::from(slot),
                    preparation_received: false,
                    own_contribution: if signers.contains(&slot) {
                        BrowserTableOwnContribution::Complete
                    } else {
                        BrowserTableOwnContribution::None
                    },
                    declined: false,
                })
                .collect(),
            comments: Vec::new(),
            can_decline: open && !approved && payment.is_some(),
            can_stop_work: false,
            can_discard: false,
            can_resume: false,
            visible: open,
            dismissed: false,
            dismissed_new_activity: false,
            pause_generation: 0,
            overlap_count: overlaps.len() as u32,
            overlap_fingerprint,
            overlaps,
            delivery: None,
            closure_reason: None,
            last_broadcast_attempt: None,
            motion,
        };
        // Only an open proposal that reviews against this device's coins can be acted on.
        let review = match &payment {
            Some(facts) if open => Some(Arc::new(BrowserTableReview {
                review: Reviewed::PostQuantum {
                    txid: id,
                    commitment,
                },
                facts: facts.clone(),
                detail: detail.clone(),
            })),
            _ => None,
        };
        Ok(BrowserTableProposalOpening {
            txid: txid.into(),
            settled: false,
            needs_wallet_refresh: open && payment.is_none(),
            detail: Some(detail),
            review,
        })
    }
}

impl relay_delivery::Context {
    /// Approve a Post-quantum proposal: read the chain for the table (the coordinator's gate
    /// wants fresh facts for the inputs and the live minimum fee rate), mark the command
    /// invoked, and hand the approval to the coordinator, which journals the consent and
    /// signs, at once or over the table's relays in later turns. If this signature completes
    /// the proposal, it is finalized and broadcast here. Returns whether the signatures were
    /// released (`false` while the signing exchange runs in the background).
    pub(super) fn p2mr_approve(
        &self,
        electrum_endpoint: &str,
        txid: Txid,
        acknowledgement: Option<&str>,
        command: command_outcomes::RecordedCommand,
        token: &ExecutionToken,
        until: NativeDeadline,
        now: u64,
    ) -> Result<bool, BrowserError> {
        let parts = self.p2mr_read_parts()?;
        let client = self.p2mr_client(
            electrum_endpoint,
            parts.network,
            read_deadline(until)?,
            token,
        )?;
        let mut tracker = open(&parts)?;
        let mut source = ElectrumSource::new(&client);
        let report = tracker
            .sync(&mut source)
            .map_err(|error| chain_read_error(&client, error))?;
        client.check().map_err(connect_error)?;
        let minimum = source.minimum_fee_rate_sat_per_kvb();
        drop(source);
        tracker
            .note_synced(WallClock.now_unix())
            .map_err(tracking_error)?;
        let chain = LiveChain {
            facts: tracker.chain_facts(true).map_err(tracking_error)?,
            minimum: Some(minimum),
            client: &client,
        };
        token.check()?;
        let mut state = self.lock()?;
        state
            .member
            .p2mr_note_used_positions(&report.used)
            .map_err(core_error)?;
        // Competing payments must have been acknowledged, exactly as they stand now; a new one
        // since the review was shown means reviewing again. Nothing is invoked before this.
        let (overlaps, fingerprint) = state.p2mr_overlaps(&txid)?;
        if !overlaps.is_empty() && acknowledgement != fingerprint.as_deref() {
            return Err(BrowserError::protocol("approve.overlaps_unacknowledged"));
        }
        let released = {
            let _invoked = mark_invoked(&state, command, token)?;
            let approval = state
                .member
                .p2mr_approve(&tracker, &chain, &txid, now)
                .map_err(approve_spend_error)?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
            !approval.pending
        };
        // The approval is saved: a failed broadcast or projection is retried by the next
        // chain read and does not undo it.
        let sent = if released {
            state
                .p2mr_broadcast_due(&tracker, &chain, now)
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        drop(chain);
        if !sent.is_empty() {
            // Read the chain again without holding the session, so the wallet lists what was
            // just sent. Best effort: the next scheduled read does the same.
            drop(state);
            let _ = resync(&mut tracker, &client);
            state = self.lock()?;
        }
        drop(client);
        let _ = state.p2mr_adopt(&tracker, parts.network, true);
        Ok(released)
    }

    /// Decline a Post-quantum proposal this member has not approved: the command is marked
    /// invoked, and the proposal closes on this device.
    pub(super) fn p2mr_decline(
        &self,
        txid: Txid,
        command: command_outcomes::RecordedCommand,
        token: &ExecutionToken,
        now: u64,
    ) -> Result<(), BrowserError> {
        token.check()?;
        let mut state = self.lock()?;
        {
            let _invoked = mark_invoked(&state, command, token)?;
            state.member.p2mr_decline(&txid, now).map_err(|error| {
                BrowserError::protocol(&format!("decline.{}", spend_reason(error)))
            })?;
            state.execution_now = now;
            state.revision = state.revision.saturating_add(1);
        }
        let _ = state.p2mr_project_motions();
        Ok(())
    }
}

impl BrowserTableSession {
    /// The Post-quantum wallet's coins and history as last read from the chain, with each
    /// coin's coordinates: a detail the snapshot does not carry. No network.
    pub fn p2mr_wallet(&self) -> Result<BrowserTableP2mrWallet, BrowserError> {
        let parts = self.lock()?.p2mr_parts()?;
        view(&open(&parts)?, parts.hrp)
    }
}
