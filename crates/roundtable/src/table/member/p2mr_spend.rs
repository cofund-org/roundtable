//! Spending a Post-quantum (profile 9) table: propose, admit, approve, sign, exchange
//! signatures, finalize and broadcast (`docs/post-quantum-multisig.md` §3, §4, §6.4), and the
//! member's side of device records (`crate::table::p2mr_devices`).
//!
//! The proposal is an ordinary `PsbtWithTerms` carrying only the unsigned proposal and the
//! coordinates ([`crate::table::p2mr_wire::Proposal`]), stamped by its proposer as every
//! proposal is. Each member reviews it with [`P2mrTable::review_payment`] against coins its
//! own wallet resolves, at the live minimum fee rate. Approval journals the user's consent,
//! passes the same chain gate as every approval (fresh, unspent, actionable inputs), then
//! signs through the state exchange of [`crate::table::p2mr_state`]. Signatures travel in
//! [`Payload::P2mrSignatures`] fragments; a receiver verifies every one against the table
//! before keeping it. With k verified signatures for every input, [`P2mrTable::finalize`]
//! builds the witnesses from the k smallest, and the transaction goes out through the chain
//! adapter after its attempt is recorded.
//!
//! # Signing in the background
//!
//! Approving completes when the user's consent is journaled (design §4). Over the table's
//! own Nostr relays the state exchange then runs in the member's turns
//! ([`crate::table::p2mr_relays`]): one exchange at a time, each bounded by its round's
//! deadline, and an approval whose exchange fails for any reason signs statelessly. Consent
//! journaled before a restart is signed after it. A device given its own
//! [`CheckpointRelays`] (tests, or a host that answers at once) signs within the approval.
//!
//! Proposals, consent, signatures, fragments, the outbox, device records and the signing
//! journal live in the table's own P2MR database: the member store's schema does not change.

use std::sync::Arc;

use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::{OutPoint, Transaction, Txid};
use roundtable_core::spend_verification::script::p2mr::{
    P2mrError, P2mrInput, P2mrPaymentReview, P2mrTable,
};
use roundtable_p2mr::keys::STATIC_CAPACITY;
use roundtable_p2mr::{AddressSecret, Coordinates, DeviceId, DeviceRecord, P2mrKey};

use super::{Member, OperatingPolicy, OsEntropy, SpendError, BACKDATE_MARGIN};
use crate::envelope::payload::Payload;
use crate::motion::broadcast::{send_after_recording, Sent};
use crate::motion::header::Header;
use crate::socket::event::Window;
use crate::socket::seams::Entropy as _;
use crate::store::orderings::LedgerError;
use crate::table::negotiation::KeyBinding;
use crate::table::p2mr_devices::{
    self, receive_position, start_positions, NewDevice, P2mrDeviceStatus, RecordIntake, Seats,
    NEAR_EXHAUSTION,
};
use crate::table::p2mr_relays::{CheckpointSlot, Round, RoundProgress, ROUND_TIMEOUT};
use crate::table::p2mr_state::{
    self as state, sign_approval, CheckpointRelays, Exchange, Fallback, OutboxKind, OwnKey,
    P2mrStore, Plan, ProposalState, Reserved, SignInput, Signed, SigningSeat, Start,
    StoredProposal,
};
use crate::table::p2mr_wire::{Fragment, Proposal, Signatures};
use crate::table::proposal_lifecycle::OriginStamp;
use crate::table::pump::Absorbing;
use crate::table::runtime::RuntimeLink;
use crate::table::seams::{ChainView, WalletView};
use crate::wallet_signer::p2mr::P2mrCustody;

/// The meta row holding the last live minimum fee rate this device saw.
const FEE_RATE: &str = "minimum_fee_rate_sat_per_kvb";
/// The relay minimum used until a live value was seen.
const DEFAULT_FEE_RATE: u64 = 1_000;
/// At most this many open proposals of one member are held at once.
pub const MAX_OPEN_PROPOSALS_PER_MEMBER: usize = 32;
/// A proposal still open this long after it was admitted expires.
pub const PROPOSAL_LIFETIME_SECONDS: u64 = 14 * 24 * 60 * 60;

/// Where this member's state checkpoints go.
#[derive(Default)]
enum Relays {
    /// The table's own Nostr relays, through the member's runtime.
    #[default]
    Table,
    /// Relays the host installed, which answer at once.
    Installed(Arc<dyn CheckpointRelays>),
    /// None: every signature is stateless.
    Disabled,
}

/// One approval's state exchange in progress over the table's relays.
struct Signing {
    txid: Txid,
    inputs: Vec<SignInput>,
    plan: Plan,
    start: Start,
    reserved: Option<Reserved>,
    round: Round<RuntimeLink>,
    slot: CheckpointSlot,
}

/// This member's Post-quantum spending state: its P2MR database, opened beside the member
/// store on first use, where its state checkpoints go, and the exchange in progress.
#[derive(Default)]
pub(super) struct Slot {
    store: Option<P2mrStore>,
    relays: Relays,
    signing: Option<Box<Signing>>,
    /// Exchanges that ended, with their signatures stored and not yet sent.
    signed: Vec<(Txid, Signed, [u8; 20])>,
    /// A device id drawn for a new record whose key the custody has not given yet.
    pending_device: Option<[u8; 20]>,
}

impl Slot {
    /// The P2MR database, once opened.
    pub(super) fn store_ref(&self) -> Option<&P2mrStore> {
        self.store.as_ref()
    }
}

/// An unsigned payment to propose from a Post-quantum table.
#[derive(Clone, Debug)]
pub struct P2mrPaymentRequest {
    /// The unsigned transaction: `nVersion` 2, confirmed table coins, outputs in random order.
    pub transaction: Transaction,
    /// Each input's coordinates, in input order.
    pub inputs: Vec<Coordinates>,
    /// The change outputs, by output index, at coordinates in the proposer's change lane.
    pub change: Vec<(usize, Coordinates)>,
}

/// What one approval did.
#[derive(Clone, Debug)]
pub struct P2mrApproval {
    /// The proposal.
    pub txid: Txid,
    /// Signing continues in the background, over the table's relays; nothing is signed yet.
    pub pending: bool,
    /// For each input, the position of its stateful signature, or `None` if stateless.
    pub positions: Vec<Option<u64>>,
    /// Each input's exact signature, with its hash type.
    pub signatures: Vec<Vec<u8>>,
    /// Why an input was signed statelessly, if any was.
    pub fallback: Option<Fallback>,
}

/// What one broadcast did.
#[derive(Clone, Debug)]
pub struct P2mrBroadcast {
    /// The backend's answer.
    pub sent: Sent,
    /// The transaction sent, or the backend's own copy when it could be read back.
    pub transaction: Transaction,
    /// Its weight.
    pub weight_wu: u64,
    /// Its absolute fee.
    pub fee_sat: u64,
    /// Its real fee rate, in satoshis per 1,000 vbytes.
    pub fee_rate_sat_per_kvb: u64,
}

/// One Post-quantum proposal as the payments page lists it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct P2mrProposalStatus {
    /// The proposal.
    pub txid: Txid,
    /// Who proposed it.
    pub proposer: u8,
    /// Its memo.
    pub memo: String,
    /// When this device admitted it.
    pub admitted_at: u64,
    /// Where its lifecycle stands.
    pub state: ProposalState,
    /// When it closed, if it did.
    pub closed_at: Option<u64>,
    /// Whether this member approved it.
    pub approved: bool,
    /// Whether this member's signing is still in progress.
    pub signing: bool,
    /// The seats with a verified signature for every input, this member's included.
    pub signers: Vec<u8>,
    /// Signatures needed for every input.
    pub threshold: u8,
    /// Whether this device sent the finalized transaction.
    pub broadcast: bool,
}

/// What a Post-quantum message did on arrival.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum P2mrIntake {
    /// A new proposal was admitted.
    Proposal,
    /// A member's verified signatures were kept.
    Signatures,
    /// A device record was accepted, or a conflicting one kept.
    Record,
    /// Already held.
    Duplicate,
    /// Kept, waiting for more fragments, for the proposal, or for an earlier record.
    Pending,
    /// Malformed, unauthenticated, over a cap, or not a valid spend, signature or record of
    /// this table.
    Refused,
}

/// Why a review failed: for now (this device has not seen a coin, or has not read the live
/// minimum fee the proposer priced at), or for good.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Refusal {
    /// A coin this device's wallet does not know yet.
    UnknownCoin,
    /// A fee below the floor at the minimum this device last read.
    Fee,
    /// Not a valid spend of this table.
    Invalid,
}

impl Refusal {
    /// Whether a later turn, after a wallet refresh, may review it differently.
    fn retryable(self) -> bool {
        matches!(self, Self::UnknownCoin | Self::Fee)
    }
}

fn review_checked(
    table: &P2mrTable,
    wallet: &impl WalletView,
    proposer: u8,
    proposal: &Proposal,
    recipients: &[u8],
    fee_rate: u64,
) -> Result<P2mrPaymentReview, Refusal> {
    let mut inputs = Vec::with_capacity(proposal.inputs.len());
    for (txin, (claimed, at)) in proposal.tx.input.iter().zip(&proposal.inputs) {
        // The coin comes from this device's own wallet, never from the proposal.
        let resolved = wallet
            .resolve(&txin.previous_output)
            .ok_or(Refusal::UnknownCoin)?;
        if resolved.txout != *claimed {
            return Err(Refusal::Invalid);
        }
        inputs.push(P2mrInput {
            outpoint: txin.previous_output,
            txout: resolved.txout,
            at: *at,
        });
    }
    table
        .review_payment(
            &proposal.tx,
            &inputs,
            proposer,
            &proposal.change,
            recipients,
            fee_rate,
        )
        .map_err(|error| match error {
            P2mrError::FeeBelowFloor { .. } => Refusal::Fee,
            _ => Refusal::Invalid,
        })
}

fn review(
    table: &P2mrTable,
    wallet: &impl WalletView,
    proposer: u8,
    proposal: &Proposal,
    recipients: &[u8],
    fee_rate: u64,
) -> Result<P2mrPaymentReview, SpendError> {
    review_checked(table, wallet, proposer, proposal, recipients, fee_rate).map_err(|refusal| {
        match refusal {
            Refusal::UnknownCoin => SpendError::UnknownInput,
            Refusal::Fee | Refusal::Invalid => SpendError::InvalidPayment,
        }
    })
}

/// Every seat's binding of a configuration, in seat order.
fn bindings(configuration: &crate::table::negotiation::Configuration) -> Vec<KeyBinding> {
    configuration
        .members
        .iter()
        .map(|(_, binding)| binding.clone())
        .collect()
}

/// Admit one authenticated Post-quantum message from the member at `author_slot`. Called by
/// the table pump before its F3 commit; every effect is idempotent, so a redelivery after a
/// crash between the two changes nothing.
pub(crate) fn intake<W: WalletView>(
    store: &P2mrStore,
    table: &Absorbing<'_, W>,
    configuration: Option<[u8; 32]>,
    author_slot: u8,
    payload: &Payload,
    now: u64,
) -> Result<P2mrIntake, LedgerError> {
    let Some(OperatingPolicy::P2mr { table: p2mr, .. }) = table.policy else {
        return Ok(P2mrIntake::Refused);
    };
    let recipients = table
        .negotiated
        .map(|c| c.recipients.clone())
        .unwrap_or_default();
    match payload {
        Payload::PsbtWithTerms {
            wallet_id,
            unsigned_txid,
            proposer_slot,
            memo,
            replaces,
            psbt,
            origin_stamp,
        } => {
            // Replacements need their own flow (design §3), not this one.
            if wallet_id != table.wallet_id || replaces.is_some() {
                return Ok(P2mrIntake::Refused);
            }
            let Ok(proposal) = Proposal::decode(psbt) else {
                return Ok(P2mrIntake::Refused);
            };
            if proposal.tx.compute_txid() != *unsigned_txid {
                return Ok(P2mrIntake::Refused);
            }
            // The proposer's own stamp, for this exact header and configuration.
            let header = Header {
                txid: *unsigned_txid,
                proposer_slot: *proposer_slot,
                memo: memo.clone(),
                replaces: None,
            };
            let Some(context) = table.context else {
                return Ok(P2mrIntake::Refused);
            };
            match OriginStamp::verify_for_profile(
                origin_stamp,
                context,
                table.roster,
                now,
                configuration,
            ) {
                Ok(stamp)
                    if stamp.txid() == *unsigned_txid
                        && stamp.slot() == *proposer_slot
                        && stamp.matches_header(&header) => {}
                _ => return Ok(P2mrIntake::Refused),
            }
            if let Some(stored) = store.proposal(unsigned_txid)? {
                return Ok(if stored.psbt == *psbt {
                    P2mrIntake::Duplicate
                } else {
                    P2mrIntake::Refused
                });
            }
            if let Some(held) = store.held_proposal(unsigned_txid)? {
                return Ok(if held.psbt == *psbt {
                    P2mrIntake::Duplicate
                } else {
                    P2mrIntake::Refused
                });
            }
            // A member holds a bounded number of open proposals on every other device,
            // counting those still waiting to be reviewed.
            if store.open_proposals_by(*proposer_slot)? + store.held_by(*proposer_slot)?
                >= MAX_OPEN_PROPOSALS_PER_MEMBER
            {
                return Ok(P2mrIntake::Refused);
            }
            let incoming = StoredProposal {
                proposer: *proposer_slot,
                memo: memo.clone(),
                psbt: psbt.clone(),
                origin: origin_stamp.clone(),
                admitted_at: now,
            };
            let fee_rate = store.meta(FEE_RATE)?.unwrap_or(DEFAULT_FEE_RATE);
            match review_checked(
                p2mr,
                table.wallet,
                *proposer_slot,
                &proposal,
                &recipients,
                fee_rate,
            ) {
                Ok(_) => {}
                // Authentic, but this device cannot review it yet: hold it and retry after
                // its wallet next refreshes, rather than refusing it for good.
                Err(refusal) if refusal.retryable() => {
                    store.hold_proposal(unsigned_txid, &incoming)?;
                    return Ok(P2mrIntake::Pending);
                }
                Err(_) => return Ok(P2mrIntake::Refused),
            }
            store.put_proposal(unsigned_txid, &incoming)?;
            // Signatures that arrived before their proposal.
            for fragments in store.complete_fragments(unsigned_txid)? {
                accept_signatures(
                    store,
                    p2mr,
                    table.wallet,
                    &recipients,
                    unsigned_txid,
                    &fragments,
                )?;
            }
            Ok(P2mrIntake::Proposal)
        }
        Payload::P2mrSignatures {
            wallet_id,
            unsigned_txid,
            fragment,
        } => {
            if wallet_id != table.wallet_id {
                return Ok(P2mrIntake::Refused);
            }
            let Ok(fragment) = Fragment::decode(fragment) else {
                return Ok(P2mrIntake::Refused);
            };
            // A member speaks only for its own seat.
            if fragment.seat != author_slot || usize::from(fragment.seat) >= table.roster.len() {
                return Ok(P2mrIntake::Refused);
            }
            if Some(fragment.seat) == table.my_slot {
                return Ok(P2mrIntake::Duplicate);
            }
            // A closed proposal needs no more signatures.
            if store
                .proposal_state(unsigned_txid)?
                .is_some_and(|(state, _)| state != ProposalState::Open)
            {
                return Ok(P2mrIntake::Duplicate);
            }
            match store.put_fragment(unsigned_txid, &fragment) {
                Err(LedgerError::Capacity) => Ok(P2mrIntake::Refused),
                Err(error) => Err(error),
                Ok(None) => Ok(P2mrIntake::Pending),
                Ok(Some(fragments)) => accept_signatures(
                    store,
                    p2mr,
                    table.wallet,
                    &recipients,
                    unsigned_txid,
                    &fragments,
                ),
            }
        }
        Payload::P2mrDeviceRecord { wallet_id, record } => {
            let (Some(configuration), Some(my_slot)) = (table.negotiated, table.my_slot) else {
                return Ok(P2mrIntake::Refused);
            };
            if wallet_id != table.wallet_id {
                return Ok(P2mrIntake::Refused);
            }
            let bindings = bindings(configuration);
            let seats = Seats {
                setup: configuration.setup,
                bindings: &bindings,
            };
            // Any member may carry any seat's record: its identity signature speaks for it.
            match p2mr_devices::intake(store, &seats, my_slot, record) {
                Ok(RecordIntake::Accepted | RecordIntake::Conflict) => Ok(P2mrIntake::Record),
                Ok(RecordIntake::Waiting) => Ok(P2mrIntake::Pending),
                Ok(RecordIntake::Duplicate) => Ok(P2mrIntake::Duplicate),
                Ok(RecordIntake::Refused) | Err(LedgerError::Capacity) => Ok(P2mrIntake::Refused),
                Err(error) => Err(error),
            }
        }
        _ => Ok(P2mrIntake::Refused),
    }
}

/// Verify a member's reassembled signatures against the table and keep them, all or none.
fn accept_signatures(
    store: &P2mrStore,
    p2mr: &P2mrTable,
    wallet: &impl WalletView,
    recipients: &[u8],
    txid: &Txid,
    fragments: &[Fragment],
) -> Result<P2mrIntake, LedgerError> {
    let Some(stored) = store.proposal(txid)? else {
        return Ok(P2mrIntake::Pending);
    };
    let proposal = Proposal::decode(&stored.psbt).map_err(|_| LedgerError::Io)?;
    // The fee was checked at admission; signatures are checked against the same spend.
    let Ok(review) = review(p2mr, wallet, stored.proposer, &proposal, recipients, 0) else {
        return Ok(P2mrIntake::Pending);
    };
    let (seat, digest) = (fragments[0].seat, fragments[0].digest);
    let assembled = Signatures::assemble(fragments);
    store.drop_fragments(txid, seat, &digest)?;
    let Ok(signatures) = assembled else {
        return Ok(P2mrIntake::Refused);
    };
    if signatures.seat != seat || signatures.signatures.len() != proposal.tx.input.len() {
        return Ok(P2mrIntake::Refused);
    }
    for (input, signature) in signatures.signatures.iter().enumerate() {
        if p2mr
            .verify_signature(&review, input, seat, signature)
            .is_err()
        {
            return Ok(P2mrIntake::Refused);
        }
    }
    for (input, signature) in signatures.signatures.iter().enumerate() {
        store.put_signature(txid, input as u32, seat, signature)?;
    }
    Ok(P2mrIntake::Signatures)
}

/// This seat's signing material: its custody, the setup id, the static key of the newest
/// device id it drew, and the keys of its earlier device ids.
struct Material {
    custody: Arc<dyn P2mrCustody>,
    setup: [u8; 32],
    current: OwnKey,
    older: Vec<OwnKey>,
}

impl Material {
    fn seat(&self, seat: u8, history: [u8; 32]) -> SigningSeat<'_> {
        SigningSeat {
            setup: self.setup,
            seat,
            device: self.current.device,
            static_key: self.current.static_key,
            cache: &self.current.cache,
            older: &self.older,
            custody: self.custody.as_ref(),
            history,
        }
    }
}

impl Member {
    /// The formed Post-quantum table, if this is one.
    pub fn p2mr_table(&self) -> Option<&P2mrTable> {
        match self.visible_operating_policy()? {
            OperatingPolicy::P2mr { table, .. } => Some(table),
            _ => None,
        }
    }

    fn p2mr_spending_table(&self) -> Result<P2mrTable, SpendError> {
        if self.plane != crate::crypto::stream::Plane::Table {
            return Err(SpendError::NotFormed);
        }
        self.p2mr_table().cloned().ok_or(SpendError::NotFormed)
    }

    /// Open this table's P2MR database beside the member store, once, and bring the table's
    /// keys up to date with the device records it holds.
    pub(super) fn ensure_p2mr_store(&mut self) -> Result<(), LedgerError> {
        if self.p2mr.store.is_none()
            && matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. }))
        {
            let path = P2mrStore::path_beside(&self.ledger.layout().database);
            self.p2mr.store = Some(P2mrStore::open(&path)?);
            self.p2mr_refresh_table()?;
        }
        Ok(())
    }

    fn p2mr_store(&mut self) -> Result<&P2mrStore, SpendError> {
        self.ensure_p2mr_store()?;
        self.p2mr.store.as_ref().ok_or(SpendError::NotFormed)
    }

    /// Install relays that keep this member's state checkpoints and answer at once, in place
    /// of the table's own relays; `None` turns stateful signing off. Whenever a relay does
    /// not answer, every signature is stateless.
    pub fn set_p2mr_checkpoint_relays(&mut self, relays: Option<Arc<dyn CheckpointRelays>>) {
        self.p2mr.relays = match relays {
            Some(relays) => Relays::Installed(relays),
            None => Relays::Disabled,
        };
    }

    /// Keep this member's state checkpoints on the table's own relays: the default.
    pub fn use_table_relays_for_p2mr_checkpoints(&mut self) {
        self.p2mr.relays = Relays::Table;
    }

    fn p2mr_recipients(&self) -> Vec<u8> {
        self.negotiated_configuration()
            .map(|c| c.recipients)
            .unwrap_or_default()
    }

    /// The stored proposal and its review at `fee_rate`.
    fn p2mr_reviewed(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        fee_rate: u64,
    ) -> Result<(StoredProposal, Proposal, P2mrPaymentReview), SpendError> {
        let table = self.p2mr_spending_table()?;
        let recipients = self.p2mr_recipients();
        let stored = self
            .p2mr_store()?
            .proposal(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let proposal = Proposal::decode(&stored.psbt).map_err(|_| SpendError::InvalidPayment)?;
        let reviewed = review(
            &table,
            wallet,
            stored.proposer,
            &proposal,
            &recipients,
            fee_rate,
        )?;
        Ok((stored, proposal, reviewed))
    }

    /// Mint a wrap, owe it to the relays, and hand it to the courier.
    fn p2mr_send(
        &mut self,
        payload: &Payload,
        txid: &Txid,
        kind: OutboxKind,
        now: u64,
    ) -> Result<[u8; 32], SpendError> {
        let minted = self.mint(payload, now).map_err(|_| SpendError::TooLarge)?;
        self.p2mr_store()?
            .queue(&minted.id, &minted.event, txid, kind)?;
        self.courier.publish(minted.id, minted.event, 0);
        Ok(minted.id)
    }

    /// Propose a payment: review it as every member will, stamp it, keep it and send it.
    /// Nothing is signed.
    pub fn p2mr_propose(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        request: &P2mrPaymentRequest,
        memo: &str,
        now: u64,
    ) -> Result<Txid, SpendError> {
        self.ensure_usable()?;
        if memo.len() > crate::envelope::payload::MAX_MEMO_BYTES {
            return Err(SpendError::TooLarge);
        }
        let table = self.p2mr_spending_table()?;
        let fee_rate = chain.minimum_fee_rate_sat_per_kvb();
        self.p2mr_store()?.set_meta(FEE_RATE, fee_rate)?;
        if request.inputs.len() != request.transaction.input.len() {
            return Err(SpendError::InvalidPayment);
        }
        let mut inputs = Vec::with_capacity(request.inputs.len());
        for (txin, at) in request.transaction.input.iter().zip(&request.inputs) {
            let resolved = wallet
                .resolve(&txin.previous_output)
                .ok_or(SpendError::UnknownInput)?;
            inputs.push((resolved.txout, *at));
        }
        let proposal = Proposal {
            tx: request.transaction.clone(),
            inputs,
            change: request.change.clone(),
        };
        let psbt = proposal.encode().map_err(|_| SpendError::InvalidPayment)?;
        let proposer = self.identity.my_slot;
        review(
            &table,
            wallet,
            proposer,
            &proposal,
            &self.p2mr_recipients(),
            fee_rate,
        )?;
        let txid = proposal.tx.compute_txid();
        let header = Header {
            txid,
            memo: memo.to_owned(),
            proposer_slot: proposer,
            replaces: None,
        };
        let origin = match self.p2mr_store()?.proposal(&txid)? {
            Some(stored) if stored.psbt == psbt && stored.memo == memo => stored.origin,
            Some(_) => return Err(SpendError::ReviewChanged),
            None => {
                if self.p2mr_store()?.open_proposals_by(proposer)? >= MAX_OPEN_PROPOSALS_PER_MEMBER
                {
                    return Err(SpendError::ProposalLimit);
                }
                let stamp = OriginStamp::sign_for_profile(
                    &self.context,
                    &header,
                    proposer,
                    now,
                    &self.seal.secret,
                    self.ledger.current_configuration_id()?,
                )
                .map_err(|_| SpendError::InvalidPayment)?;
                stamp.encode()
            }
        };
        let payload = Payload::PsbtWithTerms {
            wallet_id: self.identity.wallet_id,
            unsigned_txid: txid,
            proposer_slot: proposer,
            memo: memo.to_owned(),
            replaces: None,
            psbt: psbt.clone(),
            origin_stamp: origin.clone(),
        };
        payload.encode().map_err(|_| SpendError::TooLarge)?;
        let new = self.p2mr_store()?.put_proposal(
            &txid,
            &StoredProposal {
                proposer,
                memo: memo.to_owned(),
                psbt,
                origin,
                admitted_at: now,
            },
        )?;
        if new {
            self.p2mr_send(&payload, &txid, OutboxKind::Proposal, now)?;
        }
        Ok(txid)
    }

    /// Every Post-quantum proposal this device holds, oldest first.
    pub fn p2mr_proposals(&mut self) -> Result<Vec<Txid>, SpendError> {
        Ok(self.p2mr_store()?.proposals()?)
    }

    /// Review a held proposal for display, at the last live minimum fee rate this device saw:
    /// the rate its arrival was checked at. Approving reviews it again at the live minimum.
    /// Grants nothing.
    pub fn p2mr_review(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<P2mrPaymentReview, SpendError> {
        self.ensure_usable()?;
        let fee_rate = self
            .p2mr_store()?
            .meta(FEE_RATE)?
            .unwrap_or(DEFAULT_FEE_RATE);
        Ok(self.p2mr_reviewed(wallet, txid, fee_rate)?.2)
    }

    /// Review again every authentic proposal this device held because it could not review it
    /// on arrival (a coin its wallet had not seen, or a fee below the floor at the minimum it
    /// had read). One that now passes is admitted, with any signatures that came before it;
    /// one that is invalid, or older than [`PROPOSAL_LIFETIME_SECONDS`], is dropped.
    pub(super) fn p2mr_retry_held(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(());
        }
        self.ensure_p2mr_store()?;
        let held = self.p2mr_store()?.held_proposals()?;
        if held.is_empty() {
            return Ok(());
        }
        let table = self.p2mr_spending_table()?;
        let recipients = self.p2mr_recipients();
        let store = self.p2mr_store()?;
        let fee_rate = store.meta(FEE_RATE)?.unwrap_or(DEFAULT_FEE_RATE);
        for txid in held {
            let Some(stored) = store.held_proposal(&txid)? else {
                continue;
            };
            if now.saturating_sub(stored.admitted_at) > PROPOSAL_LIFETIME_SECONDS {
                store.drop_held(&txid)?;
                continue;
            }
            let Ok(proposal) = Proposal::decode(&stored.psbt) else {
                store.drop_held(&txid)?;
                continue;
            };
            match review_checked(
                &table,
                wallet,
                stored.proposer,
                &proposal,
                &recipients,
                fee_rate,
            ) {
                Ok(_) => {
                    store.put_proposal(
                        &txid,
                        &StoredProposal {
                            admitted_at: now,
                            ..stored
                        },
                    )?;
                    store.drop_held(&txid)?;
                    for fragments in store.complete_fragments(&txid)? {
                        accept_signatures(store, &table, wallet, &recipients, &txid, &fragments)?;
                    }
                }
                Err(refusal) if refusal.retryable() => {}
                Err(_) => store.drop_held(&txid)?,
            }
        }
        Ok(())
    }

    /// The live minimum fee rate a chain read just saw. Proposals that arrive later are
    /// admitted, and held ones reviewed for display, at the last rate noted, so a network
    /// whose minimum is below the default relay minimum (1 sat/vB) is not refused for it.
    pub fn p2mr_note_minimum_fee_rate(&mut self, sat_per_kvb: u64) -> Result<(), SpendError> {
        self.p2mr_store()?.set_meta(FEE_RATE, sat_per_kvb)?;
        Ok(())
    }

    /// This seat's signing material: its keys in the order of its device records, from the
    /// Offer's (epoch 0) to the newest accepted record, the newest signing. A key carries its
    /// tree cache only where this installation drew its device id (at formation, or for a
    /// record it wrote); every other key (a restored seat's keys from before the restore, or
    /// a record this installation did not write) signs statelessly only.
    fn p2mr_material(&mut self) -> Result<Material, SpendError> {
        let participant = &self
            .negotiation
            .as_ref()
            .ok_or(SpendError::Signing)?
            .participant;
        let (custody, setup) = participant
            .p2mr_custody()
            .map_err(|_| SpendError::Signing)?
            .ok_or(SpendError::Signing)?;
        // The formation's binding and tree cache, where this installation formed the seat.
        let formed = participant
            .p2mr_signing()
            .map_err(|_| SpendError::Signing)?
            .map(|(_, _, binding, cache)| (binding, cache));
        let (_, bindings) = self.p2mr_seats()?;
        let seat = self.identity.my_slot;
        let offer = bindings
            .get(usize::from(seat))
            .cloned()
            .ok_or(SpendError::Signing)?;
        let KeyBinding::P2mr {
            device, static_key, ..
        } = offer
        else {
            return Err(SpendError::Signing);
        };
        let cache = formed
            .filter(|(binding, _)| *binding == offer)
            .map(|(_, cache)| cache)
            .unwrap_or_default();
        let mut keys = vec![OwnKey {
            device,
            static_key: P2mrKey::from_slice(&static_key).map_err(|_| SpendError::Signing)?,
            cache,
        }];
        let store = self.p2mr_store()?;
        let drawn = store.drawn()?;
        for record in store.accepted_records(setup)? {
            if record.seat != seat {
                continue;
            }
            let cache = drawn
                .iter()
                .find(|(device, key, _)| *device == record.device.0 && *key == record.static_key)
                .map(|(_, _, cache)| cache.clone())
                .unwrap_or_default();
            keys.push(OwnKey {
                device: record.device.0,
                static_key: record.static_key,
                cache,
            });
        }
        let current = keys.pop().ok_or(SpendError::Signing)?;
        Ok(Material {
            custody,
            setup,
            current,
            older: keys,
        })
    }

    /// Each input's signature hash and this seat's key in its leaf.
    fn p2mr_sign_inputs(
        &self,
        table: &P2mrTable,
        reviewed: &P2mrPaymentReview,
        inputs: usize,
    ) -> Result<Vec<SignInput>, SpendError> {
        let seat = self.identity.my_slot;
        let mut out = Vec::with_capacity(inputs);
        for index in 0..inputs {
            let address = reviewed
                .input_address(index)
                .ok_or(SpendError::InvalidPayment)?;
            out.push(SignInput {
                index: index as u32,
                sighash: reviewed
                    .sighash(index)
                    .map_err(|_| SpendError::InvalidPayment)?,
                key: table
                    .seat_key(address, seat)
                    .map_err(|_| SpendError::Signing)?,
            });
        }
        Ok(out)
    }

    /// Approve a held proposal, then sign it and send the signatures.
    ///
    /// The review is redone at the live minimum fee rate; the inputs must pass the same chain
    /// gate as every approval (a fresh observation, no spender, every input actionable). The
    /// user's consent is journaled first. Signing then runs the state exchange: each input is
    /// signed statefully only where every record agrees, and statelessly otherwise. Over the
    /// table's own relays the exchange finishes in later turns and the approval returns
    /// `pending`. A repeated approval returns the stored bytes and sends nothing new.
    pub fn p2mr_approve(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
        now: u64,
    ) -> Result<P2mrApproval, SpendError> {
        self.ensure_usable()?;
        let table = self.p2mr_spending_table()?;
        let fee_rate = chain.minimum_fee_rate_sat_per_kvb();
        self.p2mr_store()?.set_meta(FEE_RATE, fee_rate)?;
        if self.p2mr_store()?.read_only()? {
            return Err(SpendError::Signing);
        }
        let (stored, proposal, reviewed) = self.p2mr_reviewed(wallet, txid, fee_rate)?;
        if self.p2mr_store()?.proposal_state(txid)?.map(|(s, _)| s) != Some(ProposalState::Open) {
            return Err(SpendError::Store(LedgerError::ProposalClosed));
        }
        let outpoints: Vec<OutPoint> = proposal
            .tx
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect();
        let observation = chain.observe_inputs(txid, &outpoints);
        if !observation.is_fresh {
            return Err(SpendError::StaleChain);
        }
        if observation.confirmations > 0
            || observation.spender.is_some()
            || !chain.inputs_actionable(&outpoints)
        {
            return Err(SpendError::InputsUnavailable);
        }
        let consent = sha256::Hash::hash(&stored.psbt).to_byte_array();
        self.p2mr_store()?.journal_consent(txid, consent)?;

        let inputs = self.p2mr_sign_inputs(&table, &reviewed, proposal.tx.input.len())?;
        let material = self.p2mr_material()?;
        let history = self.ledger.history_identity();
        let seat = material.seat(self.identity.my_slot, history);
        let installed = match &self.p2mr.relays {
            Relays::Installed(relays) => Some(Some(relays.clone())),
            Relays::Disabled => Some(None),
            Relays::Table if self.relays.is_empty() => Some(None),
            Relays::Table => None,
        };
        let signed = match installed {
            Some(relays) => {
                let marker = crate::table::nonce_marker::installed();
                sign_approval(
                    self.p2mr_store()?,
                    &seat,
                    marker.as_deref(),
                    relays.as_deref(),
                    &mut OsEntropy,
                    txid,
                    &inputs,
                    now,
                )?
            }
            None => {
                let plan = state::plan(self.p2mr_store()?, &seat, txid, &inputs)?;
                if plan.needs_exchange() {
                    // The exchange runs in later turns; one at a time.
                    let running = self.p2mr.signing.as_ref().map(|job| job.txid);
                    if running.is_none() {
                        drop(seat);
                        self.p2mr_start_signing(*txid, inputs, &material, now)?;
                        // An exchange that could not start signed statelessly at once.
                        let done = self.p2mr.signed.iter().position(|(id, ..)| id == txid);
                        if let Some(done) = done {
                            let (_, signed, device) = self.p2mr.signed.remove(done);
                            return self
                                .p2mr_release(&table, &reviewed, txid, signed, &device, now);
                        }
                    }
                    return Ok(P2mrApproval {
                        txid: *txid,
                        pending: true,
                        positions: Vec::new(),
                        signatures: Vec::new(),
                        fallback: None,
                    });
                }
                state::finish(self.p2mr_store()?, &seat, txid, &inputs, plan, None)?
            }
        };
        self.p2mr_release(
            &table,
            &reviewed,
            txid,
            signed,
            &material.current.device,
            now,
        )
    }

    /// Check an approval's signatures as every peer will, send them once, and note what the
    /// exchange found about this device's key.
    fn p2mr_release(
        &mut self,
        table: &P2mrTable,
        reviewed: &P2mrPaymentReview,
        txid: &Txid,
        signed: Signed,
        device: &[u8; 20],
        now: u64,
    ) -> Result<P2mrApproval, SpendError> {
        let seat = self.identity.my_slot;
        for (index, signature) in signed.signatures.iter().enumerate() {
            table
                .verify_signature(reviewed, index, seat, signature)
                .map_err(|_| SpendError::Signing)?;
        }
        // Queued once; the outbox owes them to the relays until every relay took them.
        if !self.p2mr_store()?.signatures_queued(txid)? {
            let fragments = Signatures {
                seat,
                signatures: signed.signatures.clone(),
            }
            .fragments()
            .map_err(|_| SpendError::TooLarge)?;
            for fragment in fragments {
                let payload = Payload::P2mrSignatures {
                    wallet_id: self.identity.wallet_id,
                    unsigned_txid: *txid,
                    fragment,
                };
                self.p2mr_send(&payload, txid, OutboxKind::Signatures, now)?;
            }
        }
        let store = self.p2mr_store()?;
        match signed.fallback {
            Some(Fallback::Rollback) => {
                // A rollback or a clone: draw a new device id, and move the coins.
                let restore = store.record_wanted()? == Some(NewDevice::Restore);
                store.want_record(NewDevice::Rollback)?;
                if !restore {
                    store.set_sweep_wanted(true)?;
                }
            }
            Some(Fallback::Exhausted) => store.want_record(NewDevice::Exhaustion)?,
            _ => {
                let (used, exhausted) = store.positions_used(device)?;
                if exhausted || used.saturating_add(NEAR_EXHAUSTION) >= STATIC_CAPACITY {
                    store.want_record(NewDevice::Exhaustion)?;
                }
            }
        }
        Ok(P2mrApproval {
            txid: *txid,
            pending: false,
            positions: signed.positions,
            signatures: signed.signatures,
            fallback: signed.fallback,
        })
    }

    /// Start one approval's state exchange over the table's relays. If it cannot start, the
    /// approval signs statelessly at once.
    fn p2mr_start_signing(
        &mut self,
        txid: Txid,
        inputs: Vec<SignInput>,
        material: &Material,
        now: u64,
    ) -> Result<(), SpendError> {
        let history = self.ledger.history_identity();
        let seat = material.seat(self.identity.my_slot, history);
        let plan = state::plan(self.p2mr_store()?, &seat, &txid, &inputs)?;
        if !plan.needs_exchange() {
            // Every input is signed already, or signs statelessly with an older key.
            drop(seat);
            return self.p2mr_finish_signing(txid, inputs, plan, None, material);
        }
        let marker = crate::table::nonce_marker::installed();
        let start = match state::begin(self.p2mr_store()?, &seat, marker.as_deref()) {
            Ok(start) => start,
            Err(error) => {
                drop(seat);
                return self.p2mr_finish_signing(txid, inputs, plan, Some(Err(error)), material);
            }
        };
        let slot = CheckpointSlot::new(
            self.stream.clone(),
            self.identity.wallet_id,
            self.seal.public(),
            self.publisher.public(),
            seat.checkpoint_address(),
        );
        drop(seat);
        let mut links = Vec::with_capacity(self.relays.len());
        for url in self.relays.clone() {
            match self.runtime.tally_connect(&url) {
                Ok(link) => links.push((link, url)),
                Err(_) => {
                    let failed = Err(Exchange::Fallback(Fallback::Relay));
                    return self.p2mr_finish_signing(txid, inputs, plan, Some(failed), material);
                }
            }
        }
        let window = Window {
            table_created: self.identity.table_created,
            backdate_margin: BACKDATE_MARGIN,
            now,
        };
        match Round::begin(
            links,
            slot.clone(),
            window,
            ROUND_TIMEOUT,
            &mut self.runtime,
        ) {
            Ok(round) => {
                self.p2mr.signing = Some(Box::new(Signing {
                    txid,
                    inputs,
                    plan,
                    start,
                    reserved: None,
                    round,
                    slot,
                }));
                Ok(())
            }
            Err(_) => {
                let failed = Err(Exchange::Fallback(Fallback::Relay));
                self.p2mr_finish_signing(txid, inputs, plan, Some(failed), material)
            }
        }
    }

    /// Sign once the exchange ended, and send the signatures. The review is redone against
    /// this device's wallet; if the coins are gone, nothing is sent.
    fn p2mr_finish_signing(
        &mut self,
        txid: Txid,
        inputs: Vec<SignInput>,
        plan: Plan,
        exchanged: Option<Result<Vec<Option<u64>>, Exchange>>,
        material: &Material,
    ) -> Result<(), SpendError> {
        let history = self.ledger.history_identity();
        let seat = material.seat(self.identity.my_slot, history);
        let signed = state::finish(self.p2mr_store()?, &seat, &txid, &inputs, plan, exchanged)?;
        drop(seat);
        self.p2mr
            .signed
            .push((txid, signed, material.current.device));
        Ok(())
    }

    /// Advance this member's background signing by one bounded step: the exchange in
    /// progress, or else the next approval whose consent is journaled and whose signatures
    /// are not. Then release whatever finished.
    pub(super) fn p2mr_drive_signing(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. }))
            || !matches!(self.p2mr.relays, Relays::Table)
            || self.relays.is_empty()
        {
            return Ok(());
        }
        self.ensure_p2mr_store()?;
        if self.p2mr.signing.is_none() {
            let seat = self.identity.my_slot;
            let waiting = self.p2mr_store()?.consented_unsigned(seat)?;
            if let Some(txid) = waiting.into_iter().next() {
                match self.p2mr_resume_approval(wallet, &txid, now) {
                    Ok(()) => {}
                    // Its coins or its review are gone: nothing to sign.
                    Err(SpendError::UnknownInput | SpendError::InvalidPayment) => {
                        self.p2mr_store()?
                            .close_proposal(&txid, ProposalState::Conflicted, now)?;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        if let Some(mut job) = self.p2mr.signing.take() {
            let material = self.p2mr_material()?;
            match self.p2mr_step_signing(&mut job, &material, now)? {
                Some(exchanged) => {
                    let Signing {
                        txid, inputs, plan, ..
                    } = *job;
                    self.p2mr_finish_signing(txid, inputs, plan, Some(exchanged), &material)?;
                }
                None => self.p2mr.signing = Some(job),
            }
        }
        self.p2mr_release_finished(wallet, now)
    }

    /// Start the exchange of an approval journaled earlier, if it still reviews.
    fn p2mr_resume_approval(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        now: u64,
    ) -> Result<(), SpendError> {
        let table = self.p2mr_spending_table()?;
        let (_, proposal, reviewed) = self.p2mr_reviewed(wallet, txid, 0)?;
        let inputs = self.p2mr_sign_inputs(&table, &reviewed, proposal.tx.input.len())?;
        let material = self.p2mr_material()?;
        self.p2mr_start_signing(*txid, inputs, &material, now)
    }

    /// One step of the exchange in progress: `Some` once it ended, with the positions it
    /// confirmed or why it fell back.
    fn p2mr_step_signing(
        &mut self,
        job: &mut Signing,
        material: &Material,
        now: u64,
    ) -> Result<Option<Result<Vec<Option<u64>>, Exchange>>, SpendError> {
        let relay_failed = Some(Err(Exchange::Fallback(Fallback::Relay)));
        let progress = match job.round.step(&self.publisher, now, &mut self.runtime) {
            Ok(progress) => progress,
            Err(_) => return Ok(relay_failed),
        };
        let history = self.ledger.history_identity();
        let seat = material.seat(self.identity.my_slot, history);
        let store = self.p2mr.store.as_ref().ok_or(SpendError::NotFormed)?;
        match progress {
            RoundProgress::Waiting => Ok(None),
            RoundProgress::Read(newest) => {
                if let Err(error) = state::check_read(store, &seat, &job.start, &newest) {
                    return Ok(Some(Err(error)));
                }
                let Some(marker) = crate::table::nonce_marker::installed() else {
                    return Ok(Some(Err(Exchange::Fallback(Fallback::Marker))));
                };
                let wanted = job.plan.eligible(&job.inputs);
                let reserved = match state::reserve(
                    store,
                    &seat,
                    marker.as_ref(),
                    &job.start,
                    &mut OsEntropy,
                    &job.txid,
                    &wanted,
                    now,
                ) {
                    Ok(reserved) => reserved,
                    Err(error) => return Ok(Some(Err(error))),
                };
                let Some(held) = reserved.publish.clone() else {
                    return Ok(Some(state::check_readback(store, &seat, &reserved, &[])));
                };
                let Some(event) =
                    job.slot
                        .event(&self.publisher, &self.seal, &held, &mut self.runtime)
                else {
                    return Ok(relay_failed);
                };
                if job.round.publish(event).is_err() {
                    return Ok(relay_failed);
                }
                job.reserved = Some(reserved);
                Ok(None)
            }
            RoundProgress::Confirmed(newest) => {
                let Some(reserved) = job.reserved.as_ref() else {
                    return Ok(relay_failed);
                };
                Ok(Some(state::check_readback(store, &seat, reserved, &newest)))
            }
        }
    }

    /// Send the signatures of every exchange that ended.
    fn p2mr_release_finished(
        &mut self,
        wallet: &impl WalletView,
        now: u64,
    ) -> Result<(), SpendError> {
        for (txid, signed, device) in std::mem::take(&mut self.p2mr.signed) {
            let table = self.p2mr_spending_table()?;
            let Ok((_, _, reviewed)) = self.p2mr_reviewed(wallet, &txid, 0) else {
                continue;
            };
            self.p2mr_release(&table, &reviewed, &txid, signed, &device, now)?;
        }
        Ok(())
    }

    /// The coins that this device's open proposals, and those it holds for review, spend: a
    /// new payment avoids them while other coins can pay it, so proposals rarely compete.
    pub fn p2mr_reserved_outpoints(
        &mut self,
    ) -> Result<std::collections::BTreeSet<OutPoint>, SpendError> {
        let mut reserved = std::collections::BTreeSet::new();
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(reserved);
        }
        let store = self.p2mr_store()?;
        let mut stored = Vec::new();
        for txid in store.proposals()? {
            if store.proposal_state(&txid)?.map(|(state, _)| state) == Some(ProposalState::Open) {
                stored.extend(store.proposal(&txid)?);
            }
        }
        for txid in store.held_proposals()? {
            stored.extend(store.held_proposal(&txid)?);
        }
        for proposal in stored {
            if let Ok(proposal) = Proposal::decode(&proposal.psbt) {
                reserved.extend(proposal.tx.input.iter().map(|txin| txin.previous_output));
            }
        }
        Ok(reserved)
    }

    /// The coins a proposal this device holds (admitted or held for review) spends; empty for
    /// one it does not hold.
    pub fn p2mr_proposal_inputs(&mut self, txid: &Txid) -> Result<Vec<OutPoint>, SpendError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(Vec::new());
        }
        let store = self.p2mr_store()?;
        let stored = match store.proposal(txid)? {
            Some(stored) => Some(stored),
            None => store.held_proposal(txid)?,
        };
        Ok(stored
            .and_then(|stored| Proposal::decode(&stored.psbt).ok())
            .map(|proposal| proposal.tx.input.iter().map(|txin| txin.previous_output).collect())
            .unwrap_or_default())
    }

    /// The proposals this device received and holds because it could not review them yet (a
    /// coin its wallet has not seen, or a fee below the floor at the minimum it last read),
    /// oldest first: `(txid, proposer, received_at)`. A wallet read settles them.
    pub fn p2mr_held_proposals(&mut self) -> Result<Vec<(Txid, u8, u64)>, SpendError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(Vec::new());
        }
        let store = self.p2mr_store()?;
        let mut held = Vec::new();
        for txid in store.held_proposals()? {
            if let Some(stored) = store.held_proposal(&txid)? {
                held.push((txid, stored.proposer, stored.admitted_at));
            }
        }
        Ok(held)
    }

    /// Whether this member's signing of `txid` is still in progress.
    pub fn p2mr_signing_pending(&mut self, txid: &Txid) -> Result<bool, SpendError> {
        if self
            .p2mr
            .signing
            .as_ref()
            .is_some_and(|job| job.txid == *txid)
        {
            return Ok(true);
        }
        let seat = self.identity.my_slot;
        Ok(self.p2mr_store()?.consented_unsigned(seat)?.contains(txid))
    }

    /// Every verified signature held for a proposal: `(input, seat, bytes)`.
    pub fn p2mr_signatures(&mut self, txid: &Txid) -> Result<Vec<(u32, u8, Vec<u8>)>, SpendError> {
        Ok(self.p2mr_store()?.signatures(txid)?)
    }

    /// The wraps this device sent for a proposal: `(event id, event)`, in order.
    pub fn p2mr_wraps(&mut self, txid: &Txid) -> Result<Vec<([u8; 32], Vec<u8>)>, SpendError> {
        Ok(self.p2mr_store()?.wraps(txid)?)
    }

    /// The finalized transaction, once k verified signatures exist for every input: each
    /// witness uses the k smallest. `None` while some input lacks signatures.
    pub fn p2mr_finalize(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<Option<Transaction>, SpendError> {
        let table = self.p2mr_spending_table()?;
        let (_, proposal, reviewed) = self.p2mr_reviewed(wallet, txid, 0)?;
        let mut grouped = vec![Vec::new(); proposal.tx.input.len()];
        for (input, seat, bytes) in self.p2mr_store()?.signatures(txid)? {
            grouped
                .get_mut(input as usize)
                .ok_or(SpendError::InvalidPayment)?
                .push((seat, bytes));
        }
        if grouped
            .iter()
            .any(|sigs| sigs.len() < usize::from(table.threshold()))
        {
            return Ok(None);
        }
        table
            .finalize(&reviewed, &grouped)
            .map(Some)
            .map_err(|_| SpendError::InvalidPayment)
    }

    /// Finalize and broadcast a proposal whose every input has k verified signatures. The
    /// attempt is recorded before the transaction is sent; afterwards the backend's own copy
    /// is read back, when it has one, for the fee rate the network sees.
    pub fn p2mr_broadcast(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        txid: &Txid,
    ) -> Result<P2mrBroadcast, SpendError> {
        self.ensure_usable()?;
        let transaction = self
            .p2mr_finalize(wallet, txid)?
            .ok_or(SpendError::SigningRouteBlocked)?;
        let (_, _, reviewed) = self.p2mr_reviewed(wallet, txid, 0)?;
        let outpoints: Vec<OutPoint> = transaction
            .input
            .iter()
            .map(|txin| txin.previous_output)
            .collect();
        let observation = chain.observe_inputs(txid, &outpoints);
        if !observation.is_fresh {
            return Err(SpendError::StaleChain);
        }
        if !observation.permits_signed_submission(txid)
            || !chain.inputs_submittable(txid, &outpoints)
        {
            return Err(SpendError::InputsUnavailable);
        }
        self.p2mr_store()?
            .record_broadcast(txid, &bitcoin::consensus::serialize(&transaction))?;
        let sent = send_after_recording(chain, &transaction);
        let transaction = chain
            .transaction(txid)
            .filter(|copy| copy.compute_txid() == *txid)
            .unwrap_or(transaction);
        let weight_wu = transaction.weight().to_wu();
        let fee_sat = reviewed.fee_sat();
        Ok(P2mrBroadcast {
            sent,
            transaction,
            weight_wu,
            fee_sat,
            fee_rate_sat_per_kvb: fee_sat * 1_000 / roundtable_p2mr::weight::vsize(weight_wu),
        })
    }

    /// Every Post-quantum proposal this device holds, oldest first, as the payments page
    /// lists it. Open proposals are settled against `chain` first: one whose transaction
    /// confirmed is settled, one whose input another confirmed transaction spent is
    /// conflicted, and one open past [`PROPOSAL_LIFETIME_SECONDS`] expires. A closed
    /// proposal's partial signatures are dropped and nothing more is sent for it.
    pub fn p2mr_proposal_statuses(
        &mut self,
        chain: &impl ChainView,
        now: u64,
    ) -> Result<Vec<P2mrProposalStatus>, SpendError> {
        let table = self.p2mr_spending_table()?;
        let running = self.p2mr.signing.as_ref().map(|job| job.txid);
        let seat = self.identity.my_slot;
        let store = self.p2mr_store()?;
        let waiting = store.consented_unsigned(seat)?;
        let mut out = Vec::new();
        for txid in store.proposals()? {
            let Some(stored) = store.proposal(&txid)? else {
                continue;
            };
            let Ok(proposal) = Proposal::decode(&stored.psbt) else {
                continue;
            };
            if store.proposal_state(&txid)?.map(|(s, _)| s) == Some(ProposalState::Open) {
                let outpoints: Vec<OutPoint> = proposal
                    .tx
                    .input
                    .iter()
                    .map(|txin| txin.previous_output)
                    .collect();
                let observed = chain.observe_inputs(&txid, &outpoints);
                if observed.is_fresh && observed.confirmations > 0 {
                    store.close_proposal(&txid, ProposalState::Settled, now)?;
                } else if observed.is_fresh
                    && observed.spender.is_some_and(|spender| spender != txid)
                    && observed
                        .spender_confirmations
                        .is_some_and(|depth| depth > 0)
                {
                    store.close_proposal(&txid, ProposalState::Conflicted, now)?;
                } else if now >= stored.admitted_at.saturating_add(PROPOSAL_LIFETIME_SECONDS) {
                    store.close_proposal(&txid, ProposalState::Expired, now)?;
                }
            } else if matches!(
                store.proposal_state(&txid)?.map(|(s, _)| s),
                Some(ProposalState::Declined | ProposalState::Expired)
            ) {
                // Declined here (or expired) but completed by the others: it confirmed.
                let observed = chain.observe(&txid);
                if observed.is_fresh && observed.confirmations > 0 {
                    store.settle_closed(&txid, now)?;
                }
            }
            let (state, closed_at) = store
                .proposal_state(&txid)?
                .unwrap_or((ProposalState::Open, None));
            let inputs = proposal.tx.input.len();
            let signatures = store.signatures(&txid)?;
            let signers = (0..table.members())
                .filter(|s| {
                    (0..inputs as u32).all(|i| {
                        signatures
                            .iter()
                            .any(|(input, by, _)| *input == i && by == s)
                    })
                })
                .collect();
            out.push(P2mrProposalStatus {
                txid,
                proposer: stored.proposer,
                memo: stored.memo,
                admitted_at: stored.admitted_at,
                state,
                closed_at,
                approved: store.consent(&txid)?.is_some(),
                signing: running == Some(txid) || waiting.contains(&txid),
                signers,
                threshold: table.threshold(),
                broadcast: store.broadcast_attempts(&txid)? > 0,
            });
        }
        Ok(out)
    }

    /// Decline a held proposal this member has not approved: it closes on this device, and
    /// nothing more is signed or sent for it.
    pub fn p2mr_decline(&mut self, txid: &Txid, now: u64) -> Result<(), SpendError> {
        let store = self.p2mr_store()?;
        if store.proposal(txid)?.is_none() {
            return Err(SpendError::NoSuchMotion);
        }
        if store.consent(txid)?.is_some() {
            return Err(SpendError::Store(LedgerError::ProposalIneligible));
        }
        store.close_proposal(txid, ProposalState::Declined, now)?;
        Ok(())
    }

    /// Hand every wrap still owed to the relays back to the courier, with the relays that
    /// already acknowledged it, after the member store's outbox has been reseeded for this
    /// turn: a relay that took a wrap is not sent it again.
    pub(super) fn p2mr_publish_owed(&mut self) -> Result<(), LedgerError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(());
        }
        self.ensure_p2mr_store()?;
        let Some(store) = self.p2mr.store.as_ref() else {
            return Ok(());
        };
        for (id, event, acknowledged) in store.owed()? {
            self.courier.publish(id, event, acknowledged);
        }
        Ok(())
    }

    /// Relays acknowledged owed wraps (`acknowledged`), and every relay took `published`.
    pub(super) fn p2mr_published(
        &self,
        acknowledged: &[([u8; 32], u8)],
        published: &[[u8; 32]],
    ) -> Result<(), LedgerError> {
        match self.p2mr.store.as_ref() {
            Some(store) => {
                store.acknowledge(acknowledged)?;
                store.published(published)
            }
            None => Ok(()),
        }
    }

    // Device records.

    /// Every seat's binding and the setup id, from the formed configuration.
    fn p2mr_seats(&self) -> Result<([u8; 32], Vec<KeyBinding>), SpendError> {
        let configuration = self
            .negotiated_configuration()
            .ok_or(SpendError::NotFormed)?;
        Ok((configuration.setup, bindings(&configuration)))
    }

    /// Rebuild the table's keys from every accepted device record: each seat's newest key
    /// from its start positions, and the table's receive address at the newest position
    /// where a key changed (design §6.8).
    pub(super) fn p2mr_refresh_table(&mut self) -> Result<(), LedgerError> {
        let Some(OperatingPolicy::P2mr { table, network, .. }) = &self.operating_policy else {
            return Ok(());
        };
        let (Some(configuration), Some(root), Some(store)) = (
            self.negotiated_configuration(),
            self.table_root,
            self.p2mr.store.as_ref(),
        ) else {
            return Ok(());
        };
        let records = store.accepted_records(configuration.setup)?;
        let secret = AddressSecret::derive(&configuration.setup, &root);
        // Intake accepted every record by the same rules the table checks again; should the
        // two ever disagree, the table keeps the keys it had rather than stop every turn.
        let Ok(rebuilt) = P2mrTable::new(
            configuration.setup,
            table.threshold(),
            &bindings(&configuration),
            secret,
            &records,
        ) else {
            return Ok(());
        };
        let network = *network;
        self.operating_policy = Some(OperatingPolicy::P2mr {
            table: rebuilt,
            network,
            receive: receive_position(&records),
        });
        Ok(())
    }

    /// Positions the wallet found in use on the chain: a new device record starts its key
    /// beyond them. Called after every chain read, with an empty list too: a restored seat
    /// publishes its new device record only after its first one.
    pub fn p2mr_note_used_positions(&mut self, used: &[Coordinates]) -> Result<(), SpendError> {
        let store = self.p2mr_store()?;
        store.note_used(used)?;
        store.chain_read()?;
        Ok(())
    }

    /// This seat was restored from its recovery words: the device ids it holds keys for may
    /// have signed on another installation, so none of them ever signs statefully here
    /// (SHRINCS forbids a restored signer the stateful path), and a new device id is
    /// announced once the wallet has read the chain and the key is ready.
    ///
    /// Call it before [`Self::p2mr_import_records`]: while the new record is wanted, a record
    /// of this seat from before the restore is the seat's own history, not a stranger's.
    pub fn p2mr_note_restored(&mut self) -> Result<(), SpendError> {
        let material = self.p2mr_material()?;
        let store = self.p2mr_store()?;
        for device in std::iter::once(&material.current)
            .chain(&material.older)
            .map(|key| key.device)
        {
            store.insert_device(&device, true)?;
            store.mark_rolled_back(&device)?;
        }
        store.want_record(NewDevice::Restore)?;
        store.await_chain_read()?;
        Ok(())
    }

    /// Take the device records of the table's recovery file (spec §6), as every member takes
    /// a record from the relays: each must open under its seat's identity key and follow the
    /// seat's previous record. Returns how many were accepted or kept. The table's keys and
    /// receive address follow the accepted records.
    pub fn p2mr_import_records(&mut self, records: &[Vec<u8>]) -> Result<usize, SpendError> {
        let (setup, bindings) = self.p2mr_seats()?;
        let my_seat = self.identity.my_slot;
        let seats = Seats {
            setup,
            bindings: &bindings,
        };
        let store = self.p2mr_store()?;
        let mut kept = 0;
        for record in records {
            if record.len() > p2mr_devices::MAX_RECORD_BYTES {
                return Err(SpendError::TooLarge);
            }
            match p2mr_devices::intake(store, &seats, my_seat, record)? {
                RecordIntake::Accepted | RecordIntake::Conflict | RecordIntake::Duplicate => {
                    kept += 1
                }
                RecordIntake::Waiting | RecordIntake::Refused => {}
            }
        }
        self.p2mr_refresh_table()?;
        Ok(kept)
    }

    /// Whether this installation can sign statefully for the table now: its newest key is
    /// one it drew, neither rolled back nor exhausted, stateful signing is not switched off,
    /// and the installation is not read-only. Advice for the page; each approval decides
    /// again through its state exchange.
    pub fn p2mr_signs_statefully(&mut self) -> Result<bool, SpendError> {
        if matches!(self.p2mr.relays, Relays::Disabled) {
            return Ok(false);
        }
        let material = self.p2mr_material()?;
        let store = self.p2mr_store()?;
        if material.current.cache.is_empty() || store.read_only()? {
            return Ok(false);
        }
        let (_, exhausted) = store.positions_used(&material.current.device)?;
        Ok(!exhausted && !store.rolled_back(&material.current.device)?)
    }

    /// The table's device records, alarms and wanted actions, for the Members page.
    pub fn p2mr_device_status(&mut self) -> Result<P2mrDeviceStatus, SpendError> {
        let (setup, _) = self.p2mr_seats()?;
        Ok(self.p2mr_store()?.device_status(setup)?)
    }

    /// The wire bytes of every device record this device holds, accepted or conflicting, by
    /// seat and epoch: the records of the table's recovery file (spec §6).
    pub fn p2mr_device_record_bytes(&mut self) -> Result<Vec<Vec<u8>>, SpendError> {
        self.p2mr_spending_table()?;
        Ok(self.p2mr_store()?.record_bytes()?)
    }

    /// The table's address secret (spec §2.1), for the watch-only export. It reveals every
    /// address of the table but gives no power to spend: handle it like an xpub.
    pub fn p2mr_address_secret(&self) -> Result<AddressSecret, SpendError> {
        self.p2mr_spending_table()?;
        let (setup, _) = self.p2mr_seats()?;
        let root = self.table_root.ok_or(SpendError::NotFormed)?;
        Ok(AddressSecret::derive(&setup, &root))
    }

    /// The sweep of the coins at a rolled-back key was proposed, or is no longer wanted.
    pub fn p2mr_clear_sweep_wanted(&mut self) -> Result<(), SpendError> {
        Ok(self.p2mr_store()?.set_sweep_wanted(false)?)
    }

    /// Draw a new device id through this seat's custody, derive its static key, choose its
    /// start positions beyond every position in use, sign the record with the identity key,
    /// journal it, and send it to every member. The new key signs statefully from then on;
    /// the old ones sign statelessly. Generating the key takes seconds.
    pub fn p2mr_publish_device_record(
        &mut self,
        reason: NewDevice,
        now: u64,
    ) -> Result<p2mr_devices::AcceptedRecord, SpendError> {
        self.ensure_usable()?;
        if self.p2mr_store()?.read_only()? {
            return Err(SpendError::Signing);
        }
        let (setup, bindings) = self.p2mr_seats()?;
        let my_seat = self.identity.my_slot;
        let material = self.p2mr_material()?;
        let seats = Seats {
            setup,
            bindings: &bindings,
        };
        let store = self.p2mr_store()?;
        let records = store.accepted_records(setup)?;
        let previous = records
            .iter()
            .filter(|record| record.seat == my_seat)
            .last()
            .cloned()
            .or_else(|| seats.offer(my_seat))
            .ok_or(SpendError::Signing)?;
        let mut seen: Vec<[u8; 20]> = bindings
            .iter()
            .filter_map(|binding| match binding {
                KeyBinding::P2mr { device, .. } => Some(*device),
                _ => None,
            })
            .collect();
        seen.extend(records.iter().map(|record| record.device.0));
        // A device id drawn earlier whose record was never written is used first.
        let unused = store
            .drawn()?
            .into_iter()
            .find(|(device, _, _)| !seen.contains(device));
        let (device, static_key) = match unused {
            Some((device, key, _)) => (device, key),
            None => {
                // A custody still generating the key for a device id drawn in an earlier turn
                // is asked for the same one again; nothing has used it yet.
                let device = match self.p2mr.pending_device {
                    Some(device) if !seen.contains(&device) => device,
                    _ => {
                        let mut device = [0; 20];
                        loop {
                            self.runtime.fill(&mut device).ok_or(SpendError::Signing)?;
                            if !seen.contains(&device) {
                                break;
                            }
                        }
                        device
                    }
                };
                self.p2mr.pending_device = Some(device);
                let keys = material
                    .custody
                    .keys(setup, device)
                    .map_err(|_| SpendError::Signing)?;
                self.p2mr.pending_device = None;
                let static_key =
                    P2mrKey::from_slice(&keys.static_key).map_err(|_| SpendError::Signing)?;
                static_key.check_static().map_err(|_| SpendError::Signing)?;
                // The journal, then the marker, before the device id is used.
                let store = self.p2mr_store()?;
                store.put_drawn(&device, &static_key, &keys.cache, reason)?;
                store.insert_device(&device, false)?;
                if let Some(marker) = crate::table::nonce_marker::installed() {
                    let key = roundtable_core::runtime::nonce_allocation::p2mr_state_key(
                        self.ledger.history_identity(),
                        &device,
                    );
                    marker.advance(key, 0).map_err(|_| SpendError::Signing)?;
                }
                (device, static_key)
            }
        };
        let store = self.p2mr_store()?;
        let starts = start_positions(
            &previous.starts,
            &store.positions_in_use()?,
            receive_position(&records),
        );
        let record = DeviceRecord {
            setup_id: setup,
            seat: my_seat,
            epoch: previous.epoch + 1,
            device: DeviceId(device),
            static_key,
            starts,
        };
        let bytes = material
            .custody
            .sign_device_record(setup, &record)
            .map_err(|_| SpendError::Signing)?;
        store.put_own_record(&seats, my_seat, &record, &bytes)?;
        store.record_written()?;
        self.p2mr_send_record(bytes, now)?;
        self.p2mr_refresh_table()?;
        let status = self.p2mr_store()?.device_status(setup)?;
        status
            .accepted
            .into_iter()
            .find(|accepted| accepted.seat == my_seat && accepted.epoch == record.epoch)
            .ok_or(SpendError::Signing)
    }

    fn p2mr_send_record(&mut self, record: Vec<u8>, now: u64) -> Result<(), SpendError> {
        let payload = Payload::P2mrDeviceRecord {
            wallet_id: self.identity.wallet_id,
            record,
        };
        self.p2mr_send(&payload, &Txid::all_zeros(), OutboxKind::DeviceRecord, now)?;
        Ok(())
    }

    /// One turn of device-record upkeep: announce a wanted new device id once no exchange is
    /// in progress, and publish every held record again when it is due, for as long as the
    /// table runs.
    pub(super) fn p2mr_maintain_devices(&mut self, now: u64) -> Result<(), SpendError> {
        if !matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
            return Ok(());
        }
        self.ensure_p2mr_store()?;
        if self.p2mr_store()?.read_only()? {
            return Ok(());
        }
        if let Some(reason) = self.p2mr_store()?.record_wanted()? {
            // A restored seat first reads the chain, so its new key starts beyond every
            // position in use (design §3).
            let waiting =
                reason == NewDevice::Restore && self.p2mr_store()?.awaiting_chain_read()?;
            if self.p2mr.signing.is_none() && !waiting {
                match self.p2mr_publish_device_record(reason, now) {
                    Ok(_) => {}
                    Err(SpendError::Store(error)) if error != LedgerError::ProposalIneligible => {
                        return Err(SpendError::Store(error));
                    }
                    // Custody unavailable, or the record not accepted: try again next turn.
                    Err(_) => {}
                }
            }
        }
        if self.p2mr_store()?.republication_due(now)? {
            for record in self.p2mr_store()?.record_bytes()? {
                self.p2mr_send_record(record, now)?;
            }
        }
        Ok(())
    }
}
