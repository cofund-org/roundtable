//! Protected first-admission tickets and their exact recovery evidence.
//!
//! A ticket belongs to an authenticated *inner* seal, not the outer relay
//! event. Rewrapping therefore cannot create new quota or a new admission.
//! This reducer retains actual peer-authored bytes against that peer's budget;
//! it never turns a peer-controlled decline or completion into free quota.

use std::collections::BTreeMap;

use bitcoin::hashes::{sha256, Hash as _, HashEngine as _};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{OutPoint, TxOut, Txid};
use minicbor::{bytes::ByteArray, data::Type, Decoder, Encoder};
use roundtable_core::spend_verification::script::{InputEvidence, Keychain};
use serde::{Deserialize, Serialize};

use super::{Ledger, LedgerError, RetainedArtifact};
use crate::motion::header::Header;
use crate::store::proposal_journal::Record as JournalRecord;
use crate::store::resource_budget::{Budget, Charge, Owner, Priority};
use crate::store::signing_blobs::{BlobRef, Kind};
use rusqlite::{OptionalExtension as _, Transaction};

pub(crate) type TicketId = [u8; 32];
type ReceiptRow = (u64, Vec<u8>, Vec<u8>, Vec<u8>, u8, Vec<u8>);
type MotionRow = (Vec<u8>, String, u8, Option<Vec<u8>>, u8, String);
/// Current protected identifier and authenticated bytes, without semantic proof.
pub(crate) type FixedManifestObservation = ([u8; 32], Vec<u8>);

/// Protected identity of an admitted signing session. Local unsigned templates
/// have no admitted-session identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SessionIdentity {
    pub(super) txid: Txid,
    pub(super) proposer: u8,
    pub(super) expected: [u8; 32],
}

#[cfg(test)]
std::thread_local! {
    static SESSION_MANIFEST_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn test_session_manifest_decodes() -> usize {
    SESSION_MANIFEST_DECODES.with(std::cell::Cell::get)
}

pub(super) fn decode_session_manifest(
    body: &[u8],
    session: Option<SessionIdentity>,
) -> Result<crate::motion::sign_protocol::Manifest, LedgerError> {
    #[cfg(test)]
    SESSION_MANIFEST_DECODES.with(|count| count.set(count.get() + 1));
    let manifest = crate::motion::sign_protocol::Manifest::decode(body)
        .map_err(|_| LedgerError::ContextMismatch)?;
    if let Some(session) = session {
        if manifest.id().map_err(|_| LedgerError::ContextMismatch)? != session.expected
            || manifest.proposal.proposer != session.proposer
            || manifest
                .proposal
                .txid()
                .map_err(|_| LedgerError::ContextMismatch)?
                != session.txid
        {
            return Err(LedgerError::ContextMismatch);
        }
    }
    Ok(manifest)
}

const TICKET_TAG: &[u8] = b"Roundtable/AdmissionTicket/v1";
const REQUEST_TAG: &[u8] = b"Roundtable/AdmissionRequest/v1";
const RECEIPT_TAG: &[u8] = b"Roundtable/AdmissionReceipt/v1";
const MAX_BUNDLE_BYTES: usize = Kind::AdmissionEvidence.limit() - 74;
const MAX_PSBT_BYTES: usize = 16 * 1024;
const MAX_SEAL_BYTES: usize = 65_536;
const MAX_INPUTS: usize = 512;
const MAX_MEMO_BYTES: usize = 256;
/// One 4,096-byte protected payload and its 82-byte frame overhead.
pub(crate) const FRAME_CREDIT: u64 = 4_096 + 82;
/// An original admission may need one local contribution or decline carrier:
/// outbox, retained seal, duplicate control carrier, and compact metadata.
pub(crate) const LOCAL_SQL_CREDIT: u64 = 3 * 65_536 + 4_096 + 4_096;
/// Local author F2 worst-case logical SQL: three 64-KiB carrier classes,
/// a 16-KiB PSBT, up to 112 indexed inputs and 8-KiB receipt/index overhead.
pub(crate) const LOCAL_ACTION_SQL_RESERVE: u64 = 3 * 65_536 + 16_384 + 65_536 + 8_192;
/// Maximum explicit local batch: sixteen bounded envelopes plus originals.
pub(crate) const MAX_LOCAL_ACTION_SQL_RESERVE: u64 = 16 * (2 * 65_536 + 8_192);

fn first_control_credit(members: u8) -> Option<u64> {
    u64::from(members).checked_add(8)?.checked_mul(FRAME_CREDIT)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared {
    pub ticket: TicketId,
    pub generation: u64,
    pub history: [u8; 32],
    pub context: [u8; 32],
    pub owner: u8,
    pub members: u8,
    pub txid: [u8; 32],
    /// Verified fixed-session identity, separate from the shared payment row.
    pub fixed_manifest: Option<[u8; 32]>,
    pub fixed_completion: bool,
    pub logical_id: [u8; 32],
    pub author: [u8; 32],
    pub first_admission: bool,
    /// Host-verified own-cell recovery may use protected global headroom.
    /// This fact is not taken from the peer's artifact.
    pub recovery_class: bool,
    /// Self for the first ticket; the protected original ticket for updates.
    pub primary_ticket: TicketId,
    pub memo_len: u16,
    pub psbt_len: u16,
    pub input_count: u16,
    pub seal_len: u32,
    pub request_digest: [u8; 32],
    pub bundle: BlobRef,
    /// Original evidence and historical Prepared/Applied-or-Aborted frames.
    /// This remains charged to the authenticated introducer while retained.
    pub peer_actual_charge: Charge,
    /// Future local contribution/decline capacity, charged to local/global
    /// headroom, not to the peer whose proposal might invite that action.
    pub local_reserved_charge: Charge,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Prepared(Box<Prepared>),
    Applied {
        ticket: TicketId,
        generation: u64,
        receipt_digest: [u8; 32],
    },
    Aborted {
        ticket: TicketId,
        generation: u64,
        /// Root reducer must independently prove no downstream dependency
        /// before appending this record. A nonzero digest alone is no proof.
        checked_dependency_head: [u8; 32],
    },
    /// The first durable local action is complete, so unused SQL space may
    /// return to the local pool. Control-journal credit remains promised.
    LocalSqlSettled {
        ticket: TicketId,
        generation: u64,
        retained_sql_bytes: u64,
    },
    /// Protected quorum makes the first PSBT growth promise unnecessary.
    /// Any later optional signature carrier acquires its own update charge.
    PeerSqlGrowthSettled {
        ticket: TicketId,
        generation: u64,
        retained_psbt_bytes: u16,
    },
    /// A locally authored payment or later local action has its own SQL
    /// promise before F1 can authorize signing. It is independent of an
    /// introducing peer's admission ticket.
    LocalActionSqlReserved {
        scope: [u8; 32],
        txid: [u8; 32],
        members: u8,
        generation: u64,
        bytes: u64,
    },
    /// F2/control SQL is durable; all actual rows remain in measured SQL.
    LocalActionSqlSettled {
        scope: [u8; 32],
        generation: u64,
        retained_bytes: u64,
    },
    CreditReleased {
        ticket: TicketId,
        generation: u64,
        /// Actual local contribution/decline rows that remain after unused
        /// future SQL allowance is released. Measured by the caller from its
        /// durable F2/control projection, not asserted by a peer.
        retained_sql_bytes: u64,
    },
    Cleaned {
        ticket: TicketId,
        generation: u64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Phase {
    Prepared,
    Applied,
    Aborted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Ticket {
    pub prepared: Prepared,
    pub phase: Phase,
    pub local_credit_released: bool,
    /// SQL allowance settled after durable local F2, independently of later
    /// terminal control-journal release.
    #[serde(default)]
    pub local_sql_settled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_psbt_bytes: Option<u16>,
    pub cleaned: bool,
    /// Unwritten local effect/release credit. The last frame credit is kept
    /// for a durable `CreditReleased` or abort-cleanup transition.
    pub remaining_control_credit: usize,
    /// Written admission effects and the eventual credit-release frame.
    pub spent_control_bytes: usize,
    pub retained_local_sql_bytes: u64,
    /// Historical cleanup/control frames from earlier aborted generations of
    /// this exact ticket remain charged after an exact higher-generation retry.
    pub prior_local_journal_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalActionSql {
    pub txid: [u8; 32],
    pub generation: u64,
    pub active_bytes: u64,
    pub retained_bytes: u64,
    pub spent_settlement_frames: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    pub entries: BTreeMap<TicketId, Ticket>,
    pub primary_by_txid: BTreeMap<[u8; 32], TicketId>,
    pub fixed_by_proposer: BTreeMap<([u8; 32], u8), TicketId>,
    pub local_actions: BTreeMap<[u8; 32], LocalActionSql>,
    pub budget: Budget,
    /// Outstanding admission Apply/Abort plus local control journal frames.
    /// FROST, MuSig2 and generic signer reservations are accounted elsewhere.
    pub reserved: usize,
    pub members: Option<u8>,
}

/// JSON-safe, sorted checkpoint representation. Binary identifiers stay array
/// values rather than JSON object keys; decoding rejects duplicates/order
/// changes before accepting the reconstructed budget.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    entries: Vec<(TicketId, Ticket)>,
    primary_by_txid: Vec<([u8; 32], TicketId)>,
    fixed_by_proposer: Vec<(([u8; 32], u8), TicketId)>,
    #[serde(default)]
    local_actions: Vec<([u8; 32], LocalActionSql)>,
    budget: Budget,
    reserved: usize,
    members: Option<u8>,
}

fn hash(tag: &[u8], chunks: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    for chunk in chunks {
        engine.input(chunk);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

pub(crate) fn ticket_id(history: &[u8; 32], context: &[u8; 32], logical_id: &[u8; 32]) -> TicketId {
    hash(TICKET_TAG, &[history, context, logical_id])
}

pub(crate) fn receipt_digest(prepared: &Prepared) -> [u8; 32] {
    hash(
        RECEIPT_TAG,
        &[
            &prepared.ticket,
            &prepared.generation.to_be_bytes(),
            &prepared.context,
            &prepared.txid,
            &prepared.logical_id,
            &[prepared.owner],
            &prepared.request_digest,
            &prepared.bundle.digest,
        ],
    )
}

impl Prepared {
    fn valid(&self) -> bool {
        self.generation > 0
            && (2..=20).contains(&self.members)
            && self.owner < self.members
            && self.ticket == ticket_id(&self.history, &self.context, &self.logical_id)
            && self.txid != [0; 32]
            && self.fixed_manifest != Some([0; 32])
            && !(self.fixed_completion && self.fixed_manifest.is_some())
            && self.logical_id != [0; 32]
            && (self.first_admission == (self.primary_ticket == self.ticket))
            && usize::from(self.memo_len) <= MAX_MEMO_BYTES
            && (1..=MAX_PSBT_BYTES).contains(&usize::from(self.psbt_len))
            && (1..=MAX_INPUTS).contains(&usize::from(self.input_count))
            && (1..=MAX_SEAL_BYTES).contains(&(self.seal_len as usize))
            && self.bundle.history == self.history
            && self.bundle.execution == self.ticket
            && self.bundle.kind == Kind::AdmissionEvidence
            && self.bundle.length as usize <= Kind::AdmissionEvidence.limit()
            && self.peer_actual_charge.journal_bytes == 4 * FRAME_CREDIT
            && self.peer_actual_charge.blob_bytes
                == u64::from(self.bundle.length).saturating_add(4_096)
            && self.peer_actual_charge.blob_files == 1
            && self.peer_actual_charge.sql_bytes
                == sql_actual_charge(
                    usize::from(self.memo_len),
                    usize::from(self.psbt_len),
                    self.seal_len as usize,
                    usize::from(self.input_count),
                    self.first_admission,
                )
                .unwrap_or(u64::MAX)
            && self.local_reserved_charge.journal_bytes
                == if self.first_admission {
                    first_control_credit(self.members).unwrap_or(0)
                } else {
                    0
                }
            && self.local_reserved_charge.sql_bytes
                == if self.first_admission {
                    LOCAL_SQL_CREDIT
                } else {
                    0
                }
            && self.local_reserved_charge.blob_bytes == 0
            && self.local_reserved_charge.blob_files == 0
    }
}

fn sql_actual_charge(
    memo: usize,
    psbt: usize,
    seal: usize,
    inputs: usize,
    first: bool,
) -> Option<u64> {
    // A PSBT's original seal also repairs its origin, so no second control seal
    // is stored for this path. Header and comment each retain the memo. First
    // admission owns the complete PSBT growth, input rows (68 payload bytes,
    // one 256-byte row, two 64-byte indexes each), and a 9-KiB allowance for
    // the 4-KiB summary, lifecycle fields, receipts, indexes and cursor/seen
    // metadata. Updates cannot change the inputs and retain only new evidence.
    let input_rows = if first {
        u64::try_from(inputs)
            .ok()?
            .checked_mul(32 + 36 + 256 + 2 * 64)?
    } else {
        0
    };
    u64::try_from(if first { MAX_PSBT_BYTES } else { psbt })
        .ok()?
        .checked_add(u64::try_from(memo).ok()?.checked_mul(2)?)?
        .checked_add(u64::try_from(seal).ok()?)?
        .checked_add(input_rows)?
        .checked_add(if first { 9 * 1024 } else { 4 * 1024 })
}

impl Index {
    pub(crate) fn snapshot(&self) -> Option<Snapshot> {
        self.validate()?;
        Some(Snapshot {
            entries: self
                .entries
                .iter()
                .map(|(id, ticket)| (*id, ticket.clone()))
                .collect(),
            primary_by_txid: self
                .primary_by_txid
                .iter()
                .map(|(txid, id)| (*txid, *id))
                .collect(),
            fixed_by_proposer: self
                .fixed_by_proposer
                .iter()
                .map(|(key, id)| (*key, *id))
                .collect(),
            local_actions: self
                .local_actions
                .iter()
                .map(|(txid, action)| (*txid, action.clone()))
                .collect(),
            budget: self.budget.clone(),
            reserved: self.reserved,
            members: self.members,
        })
    }

    pub(crate) fn from_snapshot(snapshot: Snapshot) -> Option<Self> {
        if snapshot
            .entries
            .windows(2)
            .any(|pair| pair[0].0 >= pair[1].0)
            || snapshot
                .primary_by_txid
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
            || snapshot
                .fixed_by_proposer
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
            || snapshot
                .local_actions
                .windows(2)
                .any(|pair| pair[0].0 >= pair[1].0)
        {
            return None;
        }
        let value = Self {
            entries: snapshot.entries.into_iter().collect(),
            primary_by_txid: snapshot.primary_by_txid.into_iter().collect(),
            fixed_by_proposer: snapshot.fixed_by_proposer.into_iter().collect(),
            local_actions: snapshot.local_actions.into_iter().collect(),
            budget: snapshot.budget,
            reserved: snapshot.reserved,
            members: snapshot.members,
        };
        value.validate()?;
        Some(value)
    }

    pub(crate) fn get(&self, ticket: &TicketId) -> Option<&Ticket> {
        self.entries.get(ticket)
    }

    pub(crate) fn live_refs(&self) -> Vec<BlobRef> {
        self.entries
            .values()
            .filter(|entry| !entry.cleaned)
            .map(|entry| entry.prepared.bundle.clone())
            .collect()
    }

    /// Spend already reserved local journal credit on one same-transaction
    /// protected lifecycle effect, including an initial origin/decline/quorum
    /// recorded during F3 while the ticket remains Prepared. The outer
    /// JournalIndex must first verify
    /// that the wrapped record is an allowed monotone effect and that its
    /// target txid matches; this check repeats the exact txid fence here.
    /// Keep one maximum frame available for a later CreditReleased record.
    pub(crate) fn effect(
        &mut self,
        ticket: TicketId,
        txid: [u8; 32],
        frame_bytes: usize,
    ) -> Option<()> {
        if !(82..=FRAME_CREDIT as usize).contains(&frame_bytes) {
            return None;
        }
        let entry = self.entries.get_mut(&ticket)?;
        if !entry.prepared.first_admission
            || !matches!(entry.phase, Phase::Prepared | Phase::Applied)
            || entry.local_credit_released
            || entry.prepared.txid != txid
            || entry.remaining_control_credit < frame_bytes.checked_add(FRAME_CREDIT as usize)?
        {
            return None;
        }
        entry.remaining_control_credit = entry.remaining_control_credit.checked_sub(frame_bytes)?;
        entry.spent_control_bytes = entry.spent_control_bytes.checked_add(frame_bytes)?;
        self.reserved = self.reserved.checked_sub(frame_bytes)?;
        Some(())
    }

    /// Returns `None` for a conflicting or unsafe protected transition. The
    /// caller passes the exact encoded frame length for the hard journal cap;
    /// this reducer never includes other protocol families' reservations.
    pub(crate) fn absorb(&mut self, record: Record, frame_bytes: usize) -> Option<()> {
        if !(82..=4_178).contains(&frame_bytes) {
            return None;
        }
        match record {
            Record::Prepared(prepared) => {
                let prepared = *prepared;
                if !prepared.valid() || self.members.is_some_and(|old| old != prepared.members) {
                    return None;
                }
                let prior_local_journal_bytes =
                    if let Some(old) = self.entries.get(&prepared.ticket) {
                        if old.prepared == prepared && old.phase == Phase::Prepared {
                            return Some(());
                        }
                        // An aborted ticket may be retried only with the exact
                        // same request/owner after its staged object was cleaned.
                        // The generation advances, and the old history's journal
                        // charge remains accounted even though its SQL/blob bytes
                        // have been removed.
                        if old.phase != Phase::Aborted
                            || !old.cleaned
                            || prepared.generation != old.prepared.generation.checked_add(1)?
                        {
                            return None;
                        }
                        let mut expected = old.prepared.clone();
                        expected.generation = prepared.generation;
                        if expected != prepared {
                            return None;
                        }
                        old.prior_local_journal_bytes
                            .checked_add(u64::try_from(old.spent_control_bytes).ok()?)?
                    } else {
                        if prepared.fixed_manifest.is_some()
                            && self
                                .fixed_by_proposer
                                .contains_key(&(prepared.txid, prepared.owner))
                        {
                            return None;
                        }
                        if prepared.first_admission {
                            if self.primary_by_txid.contains_key(&prepared.txid) {
                                return None;
                            }
                        } else {
                            let primary = self.primary_by_txid.get(&prepared.txid)?;
                            let original = self.entries.get(primary)?;
                            if primary != &prepared.primary_ticket
                                || original.prepared.context != prepared.context
                                || original.prepared.txid != prepared.txid
                                || original.phase == Phase::Aborted
                            {
                                return None;
                            }
                        }
                        0
                    };
                let mut next_budget = self.budget.clone();
                next_budget
                    .admit(
                        Owner::Peer(prepared.owner),
                        if prepared.recovery_class {
                            Priority::Protected
                        } else {
                            Priority::OptionalPeer
                        },
                        prepared.peer_actual_charge,
                        prepared.members,
                    )
                    .ok()?;
                next_budget
                    .admit(
                        Owner::Local,
                        Priority::Protected,
                        prepared.local_reserved_charge,
                        prepared.members,
                    )
                    .ok()?;
                let future =
                    usize::try_from(FRAME_CREDIT.checked_add(if prepared.first_admission {
                        prepared.local_reserved_charge.journal_bytes
                    } else {
                        FRAME_CREDIT
                    })?)
                    .ok()?;
                let reserved = self.reserved.checked_add(future)?;
                let remaining_control_credit = if prepared.first_admission {
                    usize::try_from(prepared.local_reserved_charge.journal_bytes).ok()?
                } else {
                    0
                };
                self.budget = next_budget;
                self.reserved = reserved;
                self.members = Some(prepared.members);
                if prepared.first_admission {
                    self.primary_by_txid.insert(prepared.txid, prepared.ticket);
                }
                if prepared.fixed_manifest.is_some() {
                    self.fixed_by_proposer
                        .insert((prepared.txid, prepared.owner), prepared.ticket);
                }
                self.entries.insert(
                    prepared.ticket,
                    Ticket {
                        remaining_control_credit,
                        spent_control_bytes: 0,
                        retained_local_sql_bytes: 0,
                        prior_local_journal_bytes,
                        prepared,
                        phase: Phase::Prepared,
                        local_credit_released: false,
                        local_sql_settled: false,
                        peer_psbt_bytes: None,
                        cleaned: false,
                    },
                );
            }
            Record::Applied {
                ticket,
                generation,
                receipt_digest: receipt,
            } => {
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || receipt != receipt_digest(&entry.prepared)
                    || entry.phase != Phase::Prepared
                {
                    return None;
                }
                self.reserved = self.reserved.checked_sub(
                    (if entry.prepared.first_admission {
                        FRAME_CREDIT
                    } else {
                        2 * FRAME_CREDIT
                    }) as usize,
                )?;
                entry.phase = Phase::Applied;
                if !entry.prepared.first_admission {
                    entry.local_credit_released = true;
                }
            }
            Record::Aborted {
                ticket,
                generation,
                checked_dependency_head,
            } => {
                if self.entries.values().any(|other| {
                    other.prepared.primary_ticket == ticket
                        && other.prepared.ticket != ticket
                        && !other.cleaned
                }) {
                    return None;
                }
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || entry.phase != Phase::Prepared
                    || checked_dependency_head == [0; 32]
                    || entry.spent_control_bytes != 0
                {
                    return None;
                }
                // The Apply/Abort frame has been written, but one cleanup
                // frame remains pre-reserved until the staged blob/slots have
                // actually been removed. SQL future-local allowance can go.
                let mut next_budget = self.budget.clone();
                let mut release = entry.prepared.local_reserved_charge;
                release.journal_bytes = release.journal_bytes.saturating_sub(FRAME_CREDIT);
                next_budget.release(Owner::Local, release).ok()?;
                let spent_or_freed = if entry.prepared.first_admission {
                    entry.prepared.local_reserved_charge.journal_bytes
                } else {
                    FRAME_CREDIT
                };
                self.reserved = self
                    .reserved
                    .checked_sub(usize::try_from(spent_or_freed).ok()?)?;
                self.budget = next_budget;
                entry.phase = Phase::Aborted;
                if entry.prepared.first_admission {
                    entry.remaining_control_credit = FRAME_CREDIT as usize;
                }
            }
            Record::PeerSqlGrowthSettled {
                ticket,
                generation,
                retained_psbt_bytes,
            } => {
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || entry.phase != Phase::Applied
                    || !entry.prepared.first_admission
                    || entry.local_credit_released
                    || entry.peer_psbt_bytes.is_some()
                    || retained_psbt_bytes < entry.prepared.psbt_len
                    || usize::from(retained_psbt_bytes) > MAX_PSBT_BYTES
                    || entry.remaining_control_credit
                        < frame_bytes.checked_add(FRAME_CREDIT as usize)?
                {
                    return None;
                }
                let release = MAX_PSBT_BYTES as u64 - u64::from(retained_psbt_bytes);
                let mut next_budget = self.budget.clone();
                next_budget
                    .release(
                        Owner::Peer(entry.prepared.owner),
                        Charge {
                            sql_bytes: release,
                            ..Charge::default()
                        },
                    )
                    .ok()?;
                self.budget = next_budget;
                self.reserved = self.reserved.checked_sub(frame_bytes)?;
                entry.remaining_control_credit =
                    entry.remaining_control_credit.checked_sub(frame_bytes)?;
                entry.spent_control_bytes = entry.spent_control_bytes.checked_add(frame_bytes)?;
                entry.peer_psbt_bytes = Some(retained_psbt_bytes);
            }
            Record::LocalSqlSettled {
                ticket,
                generation,
                retained_sql_bytes,
            } => {
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || entry.phase != Phase::Applied
                    || !entry.prepared.first_admission
                    || entry.local_sql_settled
                    || entry.local_credit_released
                    || retained_sql_bytes > entry.prepared.local_reserved_charge.sql_bytes
                    || frame_bytes > FRAME_CREDIT as usize
                    || entry.remaining_control_credit
                        < frame_bytes.checked_add(FRAME_CREDIT as usize)?
                {
                    return None;
                }
                let mut next_budget = self.budget.clone();
                next_budget
                    .release(
                        Owner::Local,
                        Charge {
                            sql_bytes: entry
                                .prepared
                                .local_reserved_charge
                                .sql_bytes
                                .checked_sub(retained_sql_bytes)?,
                            ..Charge::default()
                        },
                    )
                    .ok()?;
                self.reserved = self.reserved.checked_sub(frame_bytes)?;
                self.budget = next_budget;
                entry.remaining_control_credit =
                    entry.remaining_control_credit.checked_sub(frame_bytes)?;
                entry.spent_control_bytes = entry.spent_control_bytes.checked_add(frame_bytes)?;
                entry.retained_local_sql_bytes = retained_sql_bytes;
                entry.local_sql_settled = true;
            }
            Record::LocalActionSqlReserved {
                scope,
                txid,
                members,
                generation,
                bytes,
            } => {
                if scope == [0; 32]
                    || txid == [0; 32]
                    || !(2..=20).contains(&members)
                    || self.members.is_some_and(|old| old != members)
                    || generation == 0
                    || bytes == 0
                    || bytes > MAX_LOCAL_ACTION_SQL_RESERVE
                {
                    return None;
                }
                if let Some(old) = self.local_actions.get(&scope) {
                    if old.txid != txid {
                        return None;
                    }
                    if old.active_bytes > 0 {
                        return (old.generation == generation && old.active_bytes == bytes)
                            .then_some(());
                    }
                    if generation != old.generation.checked_add(1)? {
                        return None;
                    }
                } else if generation != 1 {
                    return None;
                }
                let mut next_budget = self.budget.clone();
                next_budget
                    .admit(
                        Owner::Local,
                        Priority::Protected,
                        Charge {
                            journal_bytes: FRAME_CREDIT,
                            sql_bytes: bytes,
                            ..Charge::default()
                        },
                        members,
                    )
                    .ok()?;
                self.reserved = self.reserved.checked_add(FRAME_CREDIT as usize)?;
                self.budget = next_budget;
                self.members = Some(members);
                let prior = self
                    .local_actions
                    .get(&scope)
                    .map_or(0, |item| item.spent_settlement_frames);
                self.local_actions.insert(
                    scope,
                    LocalActionSql {
                        txid,
                        generation,
                        active_bytes: bytes,
                        retained_bytes: 0,
                        spent_settlement_frames: prior,
                    },
                );
            }
            Record::LocalActionSqlSettled {
                scope,
                generation,
                retained_bytes,
            } => {
                let action = self.local_actions.get_mut(&scope)?;
                if action.generation != generation
                    || action.active_bytes == 0
                    || retained_bytes > action.active_bytes
                    || frame_bytes > FRAME_CREDIT as usize
                {
                    return None;
                }
                let mut next_budget = self.budget.clone();
                next_budget
                    .release(
                        Owner::Local,
                        Charge {
                            journal_bytes: FRAME_CREDIT
                                .checked_sub(u64::try_from(frame_bytes).ok()?)?,
                            sql_bytes: action.active_bytes,
                            ..Charge::default()
                        },
                    )
                    .ok()?;
                self.reserved = self.reserved.checked_sub(FRAME_CREDIT as usize)?;
                self.budget = next_budget;
                action.spent_settlement_frames = action
                    .spent_settlement_frames
                    .checked_add(u64::try_from(frame_bytes).ok()?)?;
                action.retained_bytes = retained_bytes;
                action.active_bytes = 0;
            }
            Record::CreditReleased {
                ticket,
                generation,
                retained_sql_bytes,
            } => {
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || entry.phase != Phase::Applied
                    || !entry.prepared.first_admission
                    || entry.local_credit_released
                {
                    return None;
                }
                if entry.remaining_control_credit < FRAME_CREDIT as usize
                    || frame_bytes > FRAME_CREDIT as usize
                    || retained_sql_bytes > entry.prepared.local_reserved_charge.sql_bytes
                    || (entry.local_sql_settled
                        && retained_sql_bytes != entry.retained_local_sql_bytes)
                {
                    return None;
                }
                let unused = entry.remaining_control_credit.checked_sub(frame_bytes)?;
                let mut next_budget = self.budget.clone();
                next_budget
                    .release(
                        Owner::Local,
                        Charge {
                            journal_bytes: u64::try_from(unused).ok()?,
                            sql_bytes: if entry.local_sql_settled {
                                0
                            } else {
                                entry
                                    .prepared
                                    .local_reserved_charge
                                    .sql_bytes
                                    .checked_sub(retained_sql_bytes)?
                            },
                            blob_bytes: 0,
                            blob_files: 0,
                        },
                    )
                    .ok()?;
                self.reserved = self.reserved.checked_sub(entry.remaining_control_credit)?;
                self.budget = next_budget;
                entry.local_credit_released = true;
                entry.spent_control_bytes = entry.spent_control_bytes.checked_add(frame_bytes)?;
                entry.remaining_control_credit = 0;
                entry.retained_local_sql_bytes = retained_sql_bytes;
            }
            Record::Cleaned { ticket, generation } => {
                let entry = self.entries.get_mut(&ticket)?;
                if entry.prepared.generation != generation
                    || entry.phase != Phase::Aborted
                    || entry.cleaned
                {
                    return None;
                }
                // Historic journal frames still occupy the protected cap; only
                // removed SQL/blob material is released after physical cleanup.
                let mut releasable = entry.prepared.peer_actual_charge;
                releasable.journal_bytes = 0;
                let mut next_budget = self.budget.clone();
                next_budget
                    .release(Owner::Peer(entry.prepared.owner), releasable)
                    .ok()?;
                if entry.prepared.first_admission {
                    if entry.remaining_control_credit != FRAME_CREDIT as usize {
                        return None;
                    }
                    next_budget
                        .release(
                            Owner::Local,
                            Charge {
                                journal_bytes: FRAME_CREDIT
                                    .checked_sub(u64::try_from(frame_bytes).ok()?)?,
                                sql_bytes: 0,
                                blob_bytes: 0,
                                blob_files: 0,
                            },
                        )
                        .ok()?;
                    entry.spent_control_bytes =
                        entry.spent_control_bytes.checked_add(frame_bytes)?;
                    entry.remaining_control_credit = 0;
                }
                self.reserved = self.reserved.checked_sub(FRAME_CREDIT as usize)?;
                self.budget = next_budget;
                entry.cleaned = true;
                entry.local_credit_released = true;
            }
        }
        Some(())
    }

    /// The budget and outstanding control reservation implied by exactly the
    /// retained tickets and local promises; `None` when any is malformed.
    /// `validate` requires the maintained counters to equal it, and
    /// settlement adopts it after removing a payment.
    pub(crate) fn expected(&self) -> Option<(Budget, usize)> {
        if self.entries.is_empty() && self.local_actions.is_empty() {
            return Some((Budget::default(), 0));
        }
        let members = self.members?;
        let mut expected_reserve = 0usize;
        let mut expected_budget = Budget::default();
        for (id, entry) in &self.entries {
            if id != &entry.prepared.ticket
                || !entry.prepared.valid()
                || entry.prepared.members != members
            {
                return None;
            }
            if (entry.cleaned && entry.phase != Phase::Aborted)
                || (!entry.prepared.first_admission
                    && entry.phase == Phase::Applied
                    && !entry.local_credit_released)
                || (entry.local_sql_settled
                    && (!entry.prepared.first_admission || entry.phase != Phase::Applied))
                || entry.retained_local_sql_bytes > entry.prepared.local_reserved_charge.sql_bytes
                || (!entry.local_credit_released
                    && !entry.local_sql_settled
                    && entry.retained_local_sql_bytes != 0)
                || (entry.phase == Phase::Aborted && entry.retained_local_sql_bytes != 0)
                || entry.peer_psbt_bytes.is_some_and(|bytes| {
                    !entry.prepared.first_admission
                        || entry.phase != Phase::Applied
                        || bytes < entry.prepared.psbt_len
                        || usize::from(bytes) > MAX_PSBT_BYTES
                })
            {
                return None;
            }
            let control =
                usize::try_from(entry.prepared.local_reserved_charge.journal_bytes).ok()?;
            let future = if entry.prepared.first_admission {
                match entry.phase {
                    Phase::Prepared => {
                        if entry
                            .spent_control_bytes
                            .checked_add(entry.remaining_control_credit)?
                            != control
                            || entry.remaining_control_credit < FRAME_CREDIT as usize
                            || entry.local_credit_released
                        {
                            return None;
                        }
                        FRAME_CREDIT.checked_add(entry.remaining_control_credit as u64)?
                    }
                    Phase::Applied if !entry.local_credit_released => {
                        if entry
                            .spent_control_bytes
                            .checked_add(entry.remaining_control_credit)?
                            != control
                            || entry.remaining_control_credit < FRAME_CREDIT as usize
                        {
                            return None;
                        }
                        entry.remaining_control_credit as u64
                    }
                    Phase::Applied => {
                        if entry.remaining_control_credit != 0
                            || entry.spent_control_bytes > control
                        {
                            return None;
                        }
                        0
                    }
                    Phase::Aborted if !entry.cleaned => {
                        if entry.remaining_control_credit != FRAME_CREDIT as usize
                            || entry.spent_control_bytes != 0
                            || entry.local_credit_released
                        {
                            return None;
                        }
                        FRAME_CREDIT
                    }
                    Phase::Aborted => {
                        if entry.remaining_control_credit != 0
                            || entry.spent_control_bytes > FRAME_CREDIT as usize
                            || !entry.local_credit_released
                        {
                            return None;
                        }
                        0
                    }
                }
            } else {
                if entry.remaining_control_credit != 0 || entry.spent_control_bytes != 0 {
                    return None;
                }
                match entry.phase {
                    Phase::Prepared => {
                        if entry.local_credit_released {
                            return None;
                        }
                        2 * FRAME_CREDIT
                    }
                    Phase::Applied => {
                        if !entry.local_credit_released {
                            return None;
                        }
                        0
                    }
                    Phase::Aborted if !entry.cleaned => {
                        if entry.local_credit_released {
                            return None;
                        }
                        FRAME_CREDIT
                    }
                    Phase::Aborted => {
                        if !entry.local_credit_released {
                            return None;
                        }
                        0
                    }
                }
            };
            expected_reserve = expected_reserve.checked_add(usize::try_from(future).ok()?)?;
            let mut actual = entry.prepared.peer_actual_charge;
            if let Some(bytes) = entry.peer_psbt_bytes {
                actual.sql_bytes = actual
                    .sql_bytes
                    .checked_sub(MAX_PSBT_BYTES as u64 - u64::from(bytes))?;
            }
            let prior = entry
                .prepared
                .generation
                .checked_sub(1)?
                .checked_mul(entry.prepared.peer_actual_charge.journal_bytes)?;
            actual.journal_bytes = actual.journal_bytes.checked_add(prior)?;
            if entry.cleaned {
                actual.sql_bytes = 0;
                actual.blob_bytes = 0;
                actual.blob_files = 0;
            }
            accrue(
                &mut expected_budget,
                Owner::Peer(entry.prepared.owner),
                actual,
            )?;
            if entry.prepared.first_admission {
                let mut local = match entry.phase {
                    Phase::Prepared => entry.prepared.local_reserved_charge,
                    Phase::Applied if entry.local_credit_released => Charge {
                        journal_bytes: entry.spent_control_bytes as u64,
                        sql_bytes: entry.retained_local_sql_bytes,
                        ..Charge::default()
                    },
                    Phase::Applied if entry.local_sql_settled => Charge {
                        journal_bytes: entry.prepared.local_reserved_charge.journal_bytes,
                        sql_bytes: entry.retained_local_sql_bytes,
                        ..Charge::default()
                    },
                    Phase::Applied => entry.prepared.local_reserved_charge,
                    Phase::Aborted => Charge {
                        journal_bytes: if entry.cleaned {
                            entry.spent_control_bytes as u64
                        } else {
                            FRAME_CREDIT
                        },
                        ..Charge::default()
                    },
                };
                local.journal_bytes = local
                    .journal_bytes
                    .checked_add(entry.prior_local_journal_bytes)?;
                accrue(&mut expected_budget, Owner::Local, local)?;
            } else if entry.prior_local_journal_bytes != 0 {
                return None;
            }
        }
        for (scope, action) in &self.local_actions {
            if *scope == [0; 32]
                || action.txid == [0; 32]
                || action.generation == 0
                || action.active_bytes > MAX_LOCAL_ACTION_SQL_RESERVE
                || (action.active_bytes == 0
                    && action.retained_bytes > MAX_LOCAL_ACTION_SQL_RESERVE)
            {
                return None;
            }
            if action.active_bytes != 0 {
                expected_reserve = expected_reserve.checked_add(FRAME_CREDIT as usize)?;
            }
            accrue(
                &mut expected_budget,
                Owner::Local,
                Charge {
                    journal_bytes: action.spent_settlement_frames.checked_add(
                        if action.active_bytes != 0 {
                            FRAME_CREDIT
                        } else {
                            0
                        },
                    )?,
                    sql_bytes: action.active_bytes,
                    ..Charge::default()
                },
            )?;
        }
        Some((expected_budget, expected_reserve))
    }

    pub(crate) fn validate(&self) -> Option<()> {
        if self.entries.is_empty() && self.local_actions.is_empty() && self.members.is_none() {
            return (self.budget == Budget::default() && self.reserved == 0).then_some(());
        }
        let members = self.members?;
        self.budget.validate(members).ok()?;
        let (expected_budget, expected_reserve) = self.expected()?;
        if self.primary_by_txid.len()
            != self
                .entries
                .values()
                .filter(|e| e.prepared.first_admission)
                .count()
        {
            return None;
        }
        for (txid, ticket) in &self.primary_by_txid {
            let entry = self.entries.get(ticket)?;
            if !entry.prepared.first_admission || &entry.prepared.txid != txid {
                return None;
            }
        }
        let expected_sessions = self
            .entries
            .iter()
            .filter_map(|(id, e)| {
                e.prepared
                    .fixed_manifest
                    .map(|_| ((e.prepared.txid, e.prepared.owner), *id))
            })
            .collect::<BTreeMap<_, _>>();
        if expected_sessions.len()
            != self
                .entries
                .values()
                .filter(|e| e.prepared.fixed_manifest.is_some())
                .count()
            || expected_sessions != self.fixed_by_proposer
        {
            return None;
        }
        (self.reserved == expected_reserve && self.budget == expected_budget).then_some(())
    }

    /// S17: drop every ticket and local SQL promise of `txid` and recompute
    /// the budget and control reservation from what remains, so every
    /// member's charge for the payment returns in one step: the actual peer
    /// charge, earlier aborted generations, and the local promises.
    ///
    /// Refused while a ticket of the payment is still `Prepared` or aborted
    /// but not cleaned: its application or cleanup frame is still owed.
    /// `members` stays: the roster size is permanent.
    pub(crate) fn settle(&mut self, txid: [u8; 32]) -> Option<()> {
        if self.entries.values().any(|e| {
            e.prepared.txid == txid
                && (e.phase == Phase::Prepared || (e.phase == Phase::Aborted && !e.cleaned))
        }) {
            return None;
        }
        let mut next = self.clone();
        next.entries.retain(|_, e| e.prepared.txid != txid);
        next.primary_by_txid.remove(&txid);
        next.fixed_by_proposer
            .retain(|(payment, _), _| *payment != txid);
        next.local_actions.retain(|_, action| action.txid != txid);
        let (budget, reserved) = next.expected()?;
        next.budget = budget;
        next.reserved = reserved;
        next.validate()?;
        *self = next;
        Some(())
    }
}

impl Record {
    /// The payment a record introduces state for. Ticket- and scope-keyed
    /// records return `None`: after settlement their ticket or scope is gone.
    pub(crate) fn txid(&self) -> Option<[u8; 32]> {
        match self {
            Self::Prepared(prepared) => Some(prepared.txid),
            Self::LocalActionSqlReserved { txid, .. } => Some(*txid),
            Self::Applied { .. }
            | Self::Aborted { .. }
            | Self::LocalSqlSettled { .. }
            | Self::PeerSqlGrowthSettled { .. }
            | Self::LocalActionSqlSettled { .. }
            | Self::CreditReleased { .. }
            | Self::Cleaned { .. } => None,
        }
    }
}

fn accrue(budget: &mut Budget, owner: Owner, charge: Charge) -> Option<()> {
    let pairs = [
        (&mut budget.journal, charge.journal_bytes),
        (&mut budget.sql, charge.sql_bytes),
        (&mut budget.blob_bytes, charge.blob_bytes),
        (&mut budget.blob_files, charge.blob_files),
    ];
    for (pool, amount) in pairs {
        pool.total = pool.total.checked_add(amount)?;
        if let Owner::Peer(seat) = owner {
            let cell = pool.peer_by_seat.get_mut(usize::from(seat))?;
            *cell = cell.checked_add(amount)?;
            pool.peer_total = pool.peer_total.checked_add(amount)?;
        }
    }
    Some(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Bundle {
    pub context: [u8; 32],
    pub owner: u8,
    pub header: Header,
    pub psbt: Vec<u8>,
    pub artifact: RetainedArtifact,
    pub evidence: Vec<InputEvidence>,
    pub protocol: ProtocolPlan,
    /// Local/legacy SQL that predates the first protected peer ticket.
    /// It is our observed baseline, never an origin asserted by the sender.
    pub prior: Option<PriorMotion>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PriorMotion {
    pub header: Header,
    pub psbt: Vec<u8>,
    pub intake_member: u8,
    pub source: crate::motion::header::FirstSeenFrom,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProtocolPlan {
    P2wsh,
    /// A verified complete key-path PSBT; no private signing session to resume.
    FixedCompletion,
    /// The complete verified fixed session; its authenticated fragment digest
    /// binds the body even if the optional inbox is subsequently reclaimed.
    Fixed {
        manifest: Vec<u8>,
    },
}

impl From<minicbor::decode::Error> for LedgerError {
    fn from(_: minicbor::decode::Error) -> Self {
        Self::ContextMismatch
    }
}

impl From<minicbor::encode::Error<std::convert::Infallible>> for LedgerError {
    fn from(_: minicbor::encode::Error<std::convert::Infallible>) -> Self {
        Self::ContextMismatch
    }
}

fn write_header_fields(e: &mut Encoder<Vec<u8>>, header: &Header) -> Result<(), LedgerError> {
    e.str(&header.memo)?;
    e.u8(header.proposer_slot)?;
    e.encode(
        header
            .replaces
            .map(|txid| ByteArray::from(txid.to_byte_array())),
    )?;
    Ok(())
}

fn read_header_fields(d: &mut Decoder<'_>, txid: Txid) -> Result<Header, LedgerError> {
    let memo = d.str()?.to_owned();
    let proposer_slot = d.u8()?;
    let replaces = d
        .decode::<Option<ByteArray<32>>>()?
        .map(|bytes| Txid::from_byte_array(bytes.into()));
    Ok(Header {
        txid,
        memo,
        proposer_slot,
        replaces,
    })
}

impl Bundle {
    fn projection_header(&self) -> &Header {
        self.prior
            .as_ref()
            .map_or(&self.header, |prior| &prior.header)
    }

    fn projection_owner(&self) -> u8 {
        self.prior
            .as_ref()
            .map_or(self.owner, |prior| prior.intake_member)
    }

    fn projection_source(&self) -> crate::motion::header::FirstSeenFrom {
        self.prior
            .as_ref()
            .map_or(crate::motion::header::FirstSeenFrom::Peer, |prior| {
                prior.source
            })
    }

    /// Exact first authenticated carrier plus independently resolved static
    /// input evidence. Fresh chain spendability is deliberately not encoded.
    fn canonical_bytes(&self) -> Result<Vec<u8>, LedgerError> {
        let mut e = Encoder::new(Vec::new());
        e.array(9)?;
        e.u8(3)?;
        e.bytes(&self.context)?;
        e.u8(self.owner)?;

        e.array(4)?;
        e.bytes(&self.header.txid.to_byte_array())?;
        write_header_fields(&mut e, &self.header)?;
        e.bytes(&self.psbt)?;
        e.array(4)?;
        e.bytes(&self.artifact.logical_id)?;
        e.bytes(&self.artifact.author.serialize())?;
        e.bytes(&self.artifact.seal_json)?;
        e.bytes(&self.artifact.txid.to_byte_array())?;

        e.array(self.evidence.len() as u64)?;
        for input in &self.evidence {
            e.array(5)?;
            e.u32(input.input_index())?;
            e.bytes(&bitcoin::consensus::serialize(&input.outpoint()))?;
            e.bytes(&bitcoin::consensus::serialize(input.txout()))?;
            e.u8(match input.keychain() {
                Keychain::External => 0,
                Keychain::Internal => 1,
            })?;
            e.u32(input.derivation_index())?;
        }
        match &self.protocol {
            ProtocolPlan::FixedCompletion => {
                e.array(1)?;
                e.u8(4)?;
            }
            ProtocolPlan::P2wsh => {
                e.array(1)?;
                e.u8(0)?;
            }
            ProtocolPlan::Fixed { manifest } => {
                e.array(2)?;
                e.u8(3)?;
                e.bytes(manifest)?;
            }
        }
        if let Some(prior) = &self.prior {
            e.array(6)?;
            write_header_fields(&mut e, &prior.header)?;
            e.bytes(&prior.psbt)?;
            e.u8(prior.intake_member)?;
            e.str(prior.source.as_text())?;
        } else {
            e.null()?;
        }
        let bytes = e.into_writer();
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(LedgerError::Capacity);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<(Self, Option<[u8; 32]>), LedgerError> {
        if bytes.len() > MAX_BUNDLE_BYTES {
            return Err(LedgerError::Capacity);
        }
        let invalid = || LedgerError::ContextMismatch;
        let mut d = Decoder::new(bytes);
        if d.array()? != Some(9) || d.u8()? != 3 {
            return Err(invalid());
        }
        let context = d.decode::<ByteArray<32>>()?.into();
        let owner = d.u8()?;
        if d.array()? != Some(4) {
            return Err(invalid());
        }
        let txid = Txid::from_byte_array(d.decode::<ByteArray<32>>()?.into());
        let header = read_header_fields(&mut d, txid)?;
        let psbt = d.bytes()?.to_vec();
        if d.array()? != Some(4) {
            return Err(invalid());
        }
        let logical_id = d.decode::<ByteArray<32>>()?.into();
        let author = XOnlyPublicKey::from_slice(d.bytes()?).map_err(|_| invalid())?;
        let seal_json = d.bytes()?.to_vec();
        let artifact_txid = d.decode::<ByteArray<32>>()?.into();
        let count = d.array()?.ok_or_else(invalid)?;
        if count > MAX_INPUTS as u64 {
            return Err(invalid());
        }
        let mut evidence = Vec::with_capacity(count as usize);
        for _ in 0..count {
            if d.array()? != Some(5) {
                return Err(invalid());
            }
            let input_index = d.u32()?;
            let outpoint: OutPoint =
                bitcoin::consensus::deserialize(d.bytes()?).map_err(|_| invalid())?;
            let txout: TxOut =
                bitcoin::consensus::deserialize(d.bytes()?).map_err(|_| invalid())?;
            let keychain = match d.u8()? {
                0 => Keychain::External,
                1 => Keychain::Internal,
                _ => return Err(invalid()),
            };
            let derivation_index = d.u32()?;
            evidence.push(InputEvidence::new(
                input_index,
                outpoint,
                txout,
                keychain,
                derivation_index,
            ));
        }
        let protocol_len = d.array()?.ok_or_else(invalid)?;
        let protocol_kind = d.u8()?;
        let protocol = match (protocol_kind, protocol_len) {
            (0, 1) => ProtocolPlan::P2wsh,
            (4, 1) => ProtocolPlan::FixedCompletion,
            (3, 2) => ProtocolPlan::Fixed {
                manifest: d.bytes()?.to_vec(),
            },

            _ => return Err(invalid()),
        };
        let prior = if d.datatype()? == Type::Null {
            d.null()?;
            None
        } else {
            if d.array()? != Some(6) {
                return Err(invalid());
            }
            let header = read_header_fields(&mut d, txid)?;
            let psbt = d.bytes()?.to_vec();
            let intake_member = d.u8()?;
            let source =
                crate::motion::header::FirstSeenFrom::from_text(d.str()?).ok_or_else(invalid)?;
            Some(PriorMotion {
                header,
                psbt,
                intake_member,
                source,
            })
        };
        let bundle = Self {
            context,
            owner,
            header,
            psbt,
            artifact: RetainedArtifact {
                logical_id,
                author,
                seal_json,
                txid: Txid::from_byte_array(artifact_txid),
            },
            evidence,
            protocol,
            prior,
        };
        if d.position() != bytes.len() {
            return Err(invalid());
        }
        let manifest_id = bundle.validate()?;
        if bundle.canonical_bytes()? != bytes {
            return Err(invalid());
        }
        Ok((bundle, manifest_id))
    }

    #[cfg(test)]
    fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        self.validate()?;
        self.canonical_bytes()
    }

    fn validate(&self) -> Result<Option<[u8; 32]>, LedgerError> {
        if self.context == [0; 32]
            || self.artifact.logical_id == [0; 32]
            || self.header.memo.len() > MAX_MEMO_BYTES
            || self.psbt.is_empty()
            || self.psbt.len() > MAX_PSBT_BYTES
            || self.artifact.seal_json.is_empty()
            || self.artifact.seal_json.len() > MAX_SEAL_BYTES
            || self.artifact.txid != self.header.txid
            || self.evidence.is_empty()
            || self.evidence.len() > MAX_INPUTS
        {
            return Err(LedgerError::ContextMismatch);
        }
        let plan_bytes = match &self.protocol {
            ProtocolPlan::P2wsh | ProtocolPlan::FixedCompletion => 0,
            ProtocolPlan::Fixed { manifest } => manifest.len(),
        };
        let mut upper = self
            .psbt
            .len()
            .checked_add(self.artifact.seal_json.len())
            .and_then(|n| n.checked_add(self.header.memo.len()))
            .and_then(|n| n.checked_add(plan_bytes))
            .and_then(|n| n.checked_add(512))
            .ok_or(LedgerError::Capacity)?;
        for input in &self.evidence {
            let script = input.txout().script_pubkey.len();
            if script > MAX_BUNDLE_BYTES {
                return Err(LedgerError::Capacity);
            }
            upper = upper
                .checked_add(script + 160)
                .ok_or(LedgerError::Capacity)?;
            if upper > MAX_BUNDLE_BYTES {
                return Err(LedgerError::Capacity);
            }
        }
        let psbt = Psbt::deserialize(&self.psbt).map_err(|_| LedgerError::ContextMismatch)?;
        if psbt.serialize() != self.psbt
            || psbt.unsigned_tx.compute_txid() != self.header.txid
            || psbt.unsigned_tx.input.len() != self.evidence.len()
        {
            return Err(LedgerError::ContextMismatch);
        }
        if let Some(prior) = &self.prior {
            if prior.header.txid != self.header.txid
                || prior.header.memo.len() > MAX_MEMO_BYTES
                || prior.intake_member >= 20
                || prior.psbt.len() > MAX_PSBT_BYTES
            {
                return Err(LedgerError::ContextMismatch);
            }
            let baseline =
                Psbt::deserialize(&prior.psbt).map_err(|_| LedgerError::ContextMismatch)?;
            if baseline.serialize() != prior.psbt || baseline.unsigned_tx != psbt.unsigned_tx {
                return Err(LedgerError::ContextMismatch);
            }
        }
        for (position, (txin, evidence)) in psbt
            .unsigned_tx
            .input
            .iter()
            .zip(&self.evidence)
            .enumerate()
        {
            if evidence.input_index() != position as u32
                || evidence.outpoint() != txin.previous_output
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        match &self.protocol {
            ProtocolPlan::P2wsh => Ok(None),
            ProtocolPlan::FixedCompletion => {
                if psbt.inputs.iter().any(|input| {
                    input
                        .tap_key_sig
                        .is_none_or(|s| s.sighash_type != bitcoin::TapSighashType::Default)
                }) {
                    return Err(LedgerError::ContextMismatch);
                }
                Ok(None)
            }
            ProtocolPlan::Fixed { manifest } => {
                let m = crate::motion::sign_protocol::Manifest::decode(manifest)
                    .map_err(|_| LedgerError::ContextMismatch)?;
                if m.proposal.proposer != self.owner
                    || m.proposal
                        .txid()
                        .map_err(|_| LedgerError::ContextMismatch)?
                        != self.header.txid
                {
                    return Err(LedgerError::ContextMismatch);
                }
                Ok(Some(m.id().map_err(|_| LedgerError::ContextMismatch)?))
            }
        }
    }

    fn prepare(
        &self,
        history: [u8; 32],
        members: u8,
        generation: u64,
        primary_ticket: Option<TicketId>,
        recovery_class: bool,
    ) -> Result<(Prepared, Vec<u8>), LedgerError> {
        if !(2..=20).contains(&members) || self.owner >= members {
            return Err(LedgerError::ContextMismatch);
        }
        let fixed_manifest = self.validate()?;
        let encoded = self.canonical_bytes()?;
        let ticket = ticket_id(&history, &self.context, &self.artifact.logical_id);
        let (reference, physical) = admission_blob(history, ticket, &encoded)?;
        let first_admission = primary_ticket.is_none();
        let primary_ticket = primary_ticket.unwrap_or(ticket);
        let peer_actual_charge = Charge {
            journal_bytes: 4 * FRAME_CREDIT,
            sql_bytes: sql_actual_charge(
                self.header.memo.len(),
                self.psbt.len(),
                self.artifact.seal_json.len(),
                self.evidence.len(),
                first_admission,
            )
            .ok_or(LedgerError::Capacity)?,
            blob_bytes: u64::from(reference.length)
                .checked_add(4_096)
                .ok_or(LedgerError::Capacity)?,
            blob_files: 1,
        };
        let prepared = Prepared {
            ticket,
            generation,
            history,
            context: self.context,
            owner: self.owner,
            members,
            txid: self.header.txid.to_byte_array(),
            fixed_manifest,
            fixed_completion: matches!(&self.protocol, ProtocolPlan::FixedCompletion),
            logical_id: self.artifact.logical_id,
            author: self.artifact.author.serialize(),
            first_admission,
            recovery_class,
            primary_ticket,
            memo_len: u16::try_from(self.header.memo.len()).map_err(|_| LedgerError::Capacity)?,
            psbt_len: u16::try_from(self.psbt.len()).map_err(|_| LedgerError::Capacity)?,
            input_count: u16::try_from(self.evidence.len()).map_err(|_| LedgerError::Capacity)?,
            seal_len: u32::try_from(self.artifact.seal_json.len())
                .map_err(|_| LedgerError::Capacity)?,
            request_digest: request_digest(&encoded),
            bundle: reference,
            peer_actual_charge,
            local_reserved_charge: Charge {
                journal_bytes: if first_admission {
                    first_control_credit(members).ok_or(LedgerError::Capacity)?
                } else {
                    0
                },
                sql_bytes: if first_admission { LOCAL_SQL_CREDIT } else { 0 },
                blob_bytes: 0,
                blob_files: 0,
            },
        };
        if !prepared.valid() {
            return Err(LedgerError::ContextMismatch);
        }
        Ok((prepared, physical))
    }
}

pub(crate) fn request_digest(bundle: &[u8]) -> [u8; 32] {
    hash(REQUEST_TAG, &[bundle])
}

/// Frame the exact evidence before reserving space or opening its directory.
fn admission_blob(
    history: [u8; 32],
    ticket: TicketId,
    bundle: &[u8],
) -> Result<(BlobRef, Vec<u8>), LedgerError> {
    crate::store::blob_format::encode(history, ticket, Kind::AdmissionEvidence, bundle)
        .map_err(crate::store::signing_blobs::format_error)
}

#[derive(Clone, Debug)]
pub(crate) struct ReceiptInput {
    prepared: Prepared,
    bundle: Bundle,
}

/// Immutable public extractions per Ledger opening, one per admission.
/// Callers must first select the current protected admission and
/// authenticate its current file. The entire Prepared value and the SHA-256
/// of the exact bytes are the key; no storage freshness, payment eligibility,
/// consent, resource availability or authority is retained.
///
/// Scans of the active sessions read every admission in turn, so a cache that
/// holds fewer than the active set evicts each entry before it is asked for
/// again and decodes every bundle on every scan. It is bounded by the bytes it
/// keeps (`MANIFEST_DECODE_CACHE_BYTES`), newest first, not by a count.
#[derive(Default)]
pub(super) struct ManifestDecodeCache(
    std::cell::RefCell<std::collections::VecDeque<DecodedManifest>>,
);
struct DecodedManifest {
    prepared: Prepared,
    encoded_digest: [u8; 32],
    manifest: Vec<u8>,
}
/// Decoded manifests kept per Ledger opening: well above the active set of a
/// table's payments (each manifest is a few tens of KiB; at most
/// `sign_protocol::MAX_OBJECT_BYTES`).
const MANIFEST_DECODE_CACHE_BYTES: usize = 8 * 1024 * 1024;
impl ManifestDecodeCache {
    fn load(&self, prepared: Prepared, encoded: Vec<u8>) -> Result<Vec<u8>, LedgerError> {
        let encoded_digest = bitcoin::hashes::sha256::Hash::hash(&encoded).to_byte_array();
        if let Some(previous) = self
            .0
            .borrow()
            .iter()
            .find(|p| p.prepared == prepared && p.encoded_digest == encoded_digest)
        {
            return Ok(previous.manifest.clone());
        }
        #[cfg(test)]
        BUNDLE_DECODES.with(|count| count.set(count.get() + 1));
        let input = ReceiptInput::decode(prepared.clone(), &encoded)?;
        let ProtocolPlan::Fixed { manifest } = input.bundle.protocol else {
            return Err(LedgerError::ContextMismatch);
        };
        // Successful canonical decoding bounds the manifest by
        // MAX_OBJECT_BYTES. A new observation of an admission replaces its
        // entry; the oldest entries leave once the kept bytes pass the bound.
        // Eviction/reopen merely repeat decoding.
        let mut entries = self.0.borrow_mut();
        entries.retain(|p| p.prepared != prepared);
        entries.push_front(DecodedManifest {
            prepared,
            encoded_digest,
            manifest: manifest.clone(),
        });
        let mut kept = 0usize;
        entries.retain(|p| {
            kept = kept.saturating_add(p.manifest.len());
            kept <= MANIFEST_DECODE_CACHE_BYTES
        });
        Ok(manifest)
    }
}
#[cfg(test)]
thread_local! {
    static BUNDLE_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl ReceiptInput {
    pub(super) fn bundle(&self) -> &Bundle {
        &self.bundle
    }

    fn decode(p: Prepared, encoded: &[u8]) -> Result<Self, LedgerError> {
        let (bundle, manifest_id) = Bundle::decode(encoded)?;
        if p.request_digest != request_digest(encoded)
            || p.ticket != ticket_id(&p.history, &bundle.context, &bundle.artifact.logical_id)
            || p.fixed_manifest != manifest_id
            || p.fixed_completion != matches!(bundle.protocol, ProtocolPlan::FixedCompletion)
            || p.context != bundle.context
            || p.owner != bundle.owner
            || p.txid != bundle.header.txid.to_byte_array()
            || p.logical_id != bundle.artifact.logical_id
            || p.author != bundle.artifact.author.serialize()
            || p.memo_len as usize != bundle.header.memo.len()
            || p.psbt_len as usize != bundle.psbt.len()
            || p.input_count as usize != bundle.evidence.len()
            || p.seal_len as usize != bundle.artifact.seal_json.len()
            || p.bundle != admission_blob(p.history, p.ticket, encoded)?.0
        {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(Self {
            prepared: p,
            bundle,
        })
    }

    fn read_motion(
        &self,
        connection: &rusqlite::Connection,
    ) -> rusqlite::Result<Option<MotionRow>> {
        connection.query_row(
            "SELECT psbt,memo,proposer_slot,replaces,intake_member,first_seen_from FROM motions WHERE txid=?1",
            [self.prepared.txid.as_slice()],
            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?))
        ).optional()
    }

    /// Missing projection rows or signature cells can be restored from this
    /// receipt. A conflicting header or original seal is a binding error.
    fn material_matches(
        &self,
        connection: &rusqlite::Connection,
        motion: Option<MotionRow>,
    ) -> Result<bool, LedgerError> {
        let p = &self.prepared;
        let Some((held, memo, proposer, replaces, introducer, source)) = motion else {
            return Ok(false);
        };
        if p.first_admission {
            let header = self.bundle.projection_header();
            if memo != header.memo
                || proposer != header.proposer_slot
                || replaces != header.replaces.map(|v| v.to_byte_array().to_vec())
                || introducer != self.bundle.projection_owner()
                || source != self.bundle.projection_source().as_text()
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let held = Psbt::deserialize(&held).map_err(|_| LedgerError::ContextMismatch)?;
        for bytes in
            std::iter::once(&self.bundle.psbt).chain(self.bundle.prior.iter().map(|p| &p.psbt))
        {
            let original = Psbt::deserialize(bytes).map_err(|_| LedgerError::ContextMismatch)?;
            if held.unsigned_tx != original.unsigned_tx
                || held.inputs.len() != original.inputs.len()
                || held
                    .inputs
                    .iter()
                    .zip(&original.inputs)
                    .any(|(current, original)| !carrier_cells_preserved(current, original))
            {
                return Ok(false);
            }
        }
        let artifact: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = connection
            .query_row(
                "SELECT author,seal_json,txid FROM retained_artifacts WHERE logical_id=?1",
                [p.logical_id.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((author, seal, artifact_txid)) = artifact else {
            return Ok(false);
        };
        if author != p.author || seal != self.bundle.artifact.seal_json || artifact_txid != p.txid {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(true)
    }
}

/// F3 must already have inserted/merged the admitted motion and retained the
/// exact authenticated inner seal in this same transaction. Original carrier
/// signatures must survive that merge, but additional valid cells may be
/// present; byte-for-byte PSBT equality is deliberately not required.
pub(crate) fn apply_receipts(
    tx: &Transaction<'_>,
    inputs: &[ReceiptInput],
) -> Result<(), LedgerError> {
    for input in inputs {
        let p = &input.prepared;
        let motion = input.read_motion(tx).map_err(|_| LedgerError::ContextMismatch)?;
        if !input.material_matches(tx, motion)? {
            return Err(LedgerError::ContextMismatch);
        }
        let receipt = receipt_digest(p);
        let changed = tx.execute(
            "INSERT INTO admission_receipts(ticket,generation,receipt_digest,txid,logical_id,owner,context) \
             VALUES(?1,?2,?3,?4,?5,?6,?7) \
             ON CONFLICT(ticket) DO UPDATE SET ticket=excluded.ticket \
             WHERE admission_receipts.generation=excluded.generation \
             AND admission_receipts.receipt_digest=excluded.receipt_digest \
             AND admission_receipts.txid=excluded.txid \
             AND admission_receipts.logical_id=excluded.logical_id \
             AND admission_receipts.owner=excluded.owner \
             AND admission_receipts.context=excluded.context",
            rusqlite::params![
                p.ticket.as_slice(),
                i64::try_from(p.generation).map_err(|_| LedgerError::Capacity)?,
                receipt.as_slice(),
                p.txid.as_slice(),
                p.logical_id.as_slice(),
                p.owner,
                p.context.as_slice(),
            ],
        )?;
        if changed != 1 {
            return Err(LedgerError::ContextMismatch);
        }
    }
    Ok(())
}

fn carrier_cells_preserved(
    current: &bitcoin::psbt::Input,
    original: &bitcoin::psbt::Input,
) -> bool {
    // The F3 caller has already independently admitted both PSBTs under its
    // wallet policy. A valid alternative signature for an existing key is not
    // allowed to displace keep-first held evidence, so compare signer keys,
    // not ECDSA/Schnorr signature bytes. The protected bundle retains every
    // exact original signature even when a held finalized witness no longer
    // exposes the partial-signature map.
    let finalized = current.final_script_witness.is_some();
    if original
        .partial_sigs
        .keys()
        .any(|key| !current.partial_sigs.contains_key(key) && !finalized)
    {
        return false;
    }
    if original.tap_key_sig.is_some() && current.tap_key_sig.is_none() && !finalized {
        return false;
    }
    if original
        .tap_script_sigs
        .keys()
        .any(|key| !current.tap_script_sigs.contains_key(key) && !finalized)
    {
        return false;
    }
    if original.final_script_witness.is_some() && !finalized {
        return false;
    }
    if original.final_script_sig.is_some() && current.final_script_sig.is_none() {
        return false;
    }
    true
}

impl Ledger {
    pub(crate) fn fixed_completion_carrier(
        &self,
        txid: &Txid,
    ) -> Result<Option<Bundle>, LedgerError> {
        let prepared = self.with_journal_index(|i| {
            Ok(i.admission
                .entries
                .values()
                .find(|e| {
                    e.prepared.txid == txid.to_byte_array()
                        && e.prepared.fixed_completion
                        && e.phase == Phase::Applied
                        && !e.cleaned
                })
                .map(|e| e.prepared.clone()))
        })?;
        prepared
            .map(|p| load_receipt_input(&self.signing_blobs(false)?, p).map(|i| i.bundle))
            .transpose()
    }

    /// Each authenticated proposer owns its own immutable session. The primary
    /// ticket remains only the common payment's admission/lifecycle provenance.
    pub(crate) fn fixed_session_manifest(
        &self,
        txid: &Txid,
        proposer: u8,
    ) -> Result<Option<Vec<u8>>, LedgerError> {
        let Some((expected, body)) = self.fixed_session_manifest_observation(txid, proposer)?
        else {
            return Ok(None);
        };
        decode_session_manifest(
            &body,
            Some(SessionIdentity {
                txid: *txid,
                proposer,
                expected,
            }),
        )?;
        Ok(Some(body))
    }

    /// Fresh protected identifier and authenticated stored bytes. This is not a
    /// validated manifest or permission. Callers must validate these bytes
    /// against current context, then match the expected ID, transaction and
    /// proposer. A retained Checked input may instead compare both exactly.
    pub(crate) fn fixed_session_manifest_observation(
        &self,
        txid: &Txid,
        proposer: u8,
    ) -> Result<Option<FixedManifestObservation>, LedgerError> {
        let local = self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .proposers
                .bindings
                .get(&(txid.to_byte_array(), proposer))
                .and_then(|id| i.fixed_acts.proposers.entries.get(id))
                .and_then(|p| {
                    p.manifest
                        .as_ref()
                        .map(|m| (p.manifest_id.unwrap_or([0; 32]), m.clone()))
                }))
        })?;
        let protected = local.or(self
            .fixed_capacity(txid)?
            .and_then(|c| c.roots.get(&proposer).map(|r| (r.id, r.manifest.clone()))));
        if let Some((expected, reference)) = protected {
            return Ok(Some((expected, self.fixed_read(&reference)?)));
        }
        let prepared = self.with_journal_index(|i| {
            Ok(i.admission
                .fixed_by_proposer
                .get(&(txid.to_byte_array(), proposer))
                .and_then(|id| i.admission.entries.get(id))
                .filter(|e| e.phase != Phase::Aborted && !e.cleaned)
                .map(|e| e.prepared.clone()))
        })?;
        let Some(prepared) = prepared else {
            return Ok(None);
        };
        let expected = prepared
            .fixed_manifest
            .ok_or(LedgerError::ContextMismatch)?;
        // Authenticate the actual current file even on an exact decoding hit.
        // The current protected lookup above still checks abort/cleanup state.
        let blobs = self.signing_blobs(false)?;
        let encoded = self
            .manifest_file_cache
            .borrow_mut()
            .read(&blobs, &prepared.bundle)?;
        let manifest = self.manifest_decode_cache.load(prepared, encoded)?;
        Ok(Some((expected, manifest)))
    }
    pub(crate) fn fixed_session_proposers(&self, txid: &Txid) -> Result<Vec<u8>, LedgerError> {
        self.with_journal_index(|i| {
            let mut seats = i
                .admission
                .fixed_by_proposer
                .range((txid.to_byte_array(), 0)..=(txid.to_byte_array(), 19))
                .filter_map(|((_, seat), id)| {
                    i.admission
                        .entries
                        .get(id)
                        .filter(|e| e.phase == Phase::Applied && !e.cleaned)
                        .map(|_| *seat)
                })
                .collect::<std::collections::BTreeSet<_>>();
            if let Some(c) = i.fixed_acts.capacity.get(&txid.to_byte_array()) {
                seats.extend(c.roots.keys());
            }
            seats.extend(
                i.fixed_acts
                    .proposers
                    .entries
                    .values()
                    .filter(|p| p.txid == txid.to_byte_array() && p.manifest.is_some())
                    .map(|p| p.seat),
            );
            Ok(seats.into_iter().collect())
        })
    }

    /// The immutable protocol plan pinned by the protected first ticket. A
    /// later carrier uses this exact plan even if local merged cells or relay
    /// order have changed since its first sighting.
    #[cfg(test)]
    pub(crate) fn admission_protocol_plan(
        &self,
        txid: &Txid,
    ) -> Result<Option<ProtocolPlan>, LedgerError> {
        let primary = self.with_journal_index(|index| {
            Ok(index
                .admission
                .primary_by_txid
                .get(&txid.to_byte_array())
                .and_then(|ticket| index.admission.get(ticket))
                .cloned())
        })?;
        let Some(entry) = primary else {
            return Ok(None);
        };
        // An aborted, physically cleaned first ticket may retry only its own
        // exact request with a higher generation; its bundle is intentionally
        // gone. The caller must recompute a candidate, and Prepared validation
        // compares it with the protected old request digest.
        if entry.phase == Phase::Aborted && entry.cleaned {
            return Ok(None);
        }
        if entry.phase == Phase::Aborted || entry.cleaned {
            return Err(LedgerError::ContextMismatch);
        }
        let blobs = self.signing_blobs(false)?;
        let input = load_receipt_input(&blobs, entry.prepared)?;
        Ok(Some(input.bundle.protocol))
    }

    /// Stage an exact authenticated first-carrier or useful later inner seal.
    /// All logical capacity checks happen before the first filesystem effect.
    /// The caller supplies wallet-resolved static evidence, not peer-declared
    /// ownership, and must have independently authenticated `artifact`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_admission(
        &mut self,
        context: [u8; 32],
        owner: u8,
        members: u8,
        header: &Header,
        canonical_psbt: &[u8],
        artifact: &RetainedArtifact,
        evidence: &[InputEvidence],
        protocol: &ProtocolPlan,
        recovered: bool,
    ) -> Result<TicketId, LedgerError> {
        self.check_durable()?;
        // S17: a settled payment is never admitted again. A re-sent inner seal
        // would otherwise find no ticket and be charged as a new admission.
        if self.is_settled(&header.txid)? {
            return Err(LedgerError::ProposalClosed);
        }
        let ticket = ticket_id(&self.store.install, &context, &artifact.logical_id);
        let (existing, primary) = self.with_journal_index(|index| {
            Ok((
                index.admission.get(&ticket).cloned(),
                index
                    .admission
                    .primary_by_txid
                    .get(&header.txid.to_byte_array())
                    .copied(),
            ))
        })?;
        if let Some(entry) = &existing {
            if entry.prepared.owner != owner
                || entry.prepared.context != context
                || entry.prepared.txid != header.txid.to_byte_array()
            {
                return Err(LedgerError::ContextMismatch);
            }
            if entry.phase != Phase::Aborted {
                let blobs = self.signing_blobs(false)?;
                let saved = load_receipt_input(&blobs, entry.prepared.clone())?;
                drop(blobs);
                if saved.bundle.context != context
                    || saved.bundle.owner != owner
                    || saved.bundle.header != *header
                    || saved.bundle.psbt.as_slice() != canonical_psbt
                    || saved.bundle.artifact != *artifact
                    || saved.bundle.evidence.as_slice() != evidence
                {
                    return Err(LedgerError::ContextMismatch);
                }
                return Ok(ticket);
            }
            if !entry.cleaned {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let bundle = Bundle {
            context,
            owner,
            header: header.clone(),
            psbt: canonical_psbt.to_vec(),
            artifact: artifact.clone(),
            evidence: evidence.to_vec(),
            protocol: protocol.clone(),
            prior: if primary.is_none() {
                self.motion(&header.txid)?.map(|motion| PriorMotion {
                    header: motion.header,
                    psbt: motion.psbt,
                    intake_member: motion.intake_member,
                    source: motion.first_seen_from,
                })
            } else {
                None
            },
        };
        if let Some(primary) = primary {
            let original = self
                .admission_receipt_inputs(&[primary])?
                .into_iter()
                .next()
                .ok_or(LedgerError::ContextMismatch)?;
            if original.bundle.context != context || original.bundle.evidence.as_slice() != evidence
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let generation = existing
            .as_ref()
            .map_or(Some(1), |e| e.prepared.generation.checked_add(1))
            .ok_or(LedgerError::Capacity)?;
        let (prepared, physical) = bundle.prepare(
            self.store.install,
            members,
            generation,
            primary.filter(|id| *id != ticket),
            existing.as_ref().map_or(recovered, |entry| entry.prepared.recovery_class),
        )?;
        // Current plans retain only the verified public admission bundle here.
        // Private acts reserve their own completion path at explicit approval.
        let prospective = prepared.peer_actual_charge;
        self.preflight_peer_resources(
            owner,
            members,
            prospective,
            prepared.local_reserved_charge,
            recovered,
        )?;
        let reference = prepared.bundle.clone();
        let record = Record::Prepared(Box::new(prepared));
        let protected = JournalRecord::Admission(record.clone());
        let payload = protected.encode().ok_or(LedgerError::Capacity)?;
        let frame = payload.len().checked_add(82).ok_or(LedgerError::Capacity)?;
        self.with_journal_index(|index| {
            let mut next = index.admission.clone();
            next.absorb(record.clone(), frame)
                .ok_or(LedgerError::Capacity)?;
            Ok(())
        })?;
        self.reserve_journal_records(&[protected])?;
        let blobs = self.signing_blobs(true)?;
        blobs.install(&reference, &physical)?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::AdmissionStaged.reached();
        if let Err(error) = self.append_journal_payload(&payload) {
            self.require_reopen();
            return Err(error);
        }
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::Cut::AdmissionPrepared.reached();
        Ok(ticket)
    }

    /// Read and verify staged evidence before F3 starts its SQL transaction.
    pub(crate) fn admission_receipt_inputs(
        &self,
        tickets: &[TicketId],
    ) -> Result<Vec<ReceiptInput>, LedgerError> {
        if tickets.len() > 64 {
            return Err(LedgerError::Capacity);
        }
        let prepared = self.with_journal_index(|index| {
            tickets
                .iter()
                .map(|id| {
                    index
                        .admission
                        .get(id)
                        .filter(|entry| entry.phase != Phase::Aborted && !entry.cleaned)
                        .map(|entry| entry.prepared.clone())
                        .ok_or(LedgerError::ContextMismatch)
                })
                .collect::<Result<Vec<_>, _>>()
        })?;
        let blobs = self.signing_blobs(false)?;
        prepared
            .into_iter()
            .map(|p| load_receipt_input(&blobs, p))
            .collect()
    }

    /// Bounded page of still-live staged admissions for open recovery. A
    /// journaled Applied ticket whose SQL receipt vanished after rollback is
    /// included; an aborted/cleaned ticket cannot grant a new F3 or F1 action.
    pub(crate) fn admission_recovery_page(
        &self,
        after: Option<TicketId>,
        limit: usize,
        first_admission: bool,
    ) -> Result<Vec<ReceiptInput>, LedgerError> {
        if limit == 0 || limit > 64 {
            return Err(LedgerError::Capacity);
        }
        let prepared = self.with_journal_index(|index| {
            Ok(index
                .admission
                .entries
                .iter()
                .filter(|(id, entry)| {
                    after.is_none_or(|last| **id > last)
                        && entry.phase != Phase::Aborted
                        && !entry.cleaned
                        && entry.prepared.first_admission == first_admission
                })
                .take(limit)
                .map(|(_, entry)| entry.prepared.clone())
                .collect::<Vec<_>>())
        })?;
        if prepared.is_empty() {
            return Ok(Vec::new());
        }
        let blobs = self.signing_blobs(false)?;
        prepared
            .into_iter()
            .map(|p| load_receipt_input(&blobs, p))
            .collect()
    }

    /// Restore only exact previously admitted inner carriers after a database
    /// rollback. Run this inside the private open path **after** selected
    /// checkpoint selector/SQL barriers are durable and before exposing the
    /// owner or cleaning unreferenced signing objects. This may append initial
    /// FROST/MuSig and Applied frames, so calling it before selector repair is
    /// unsafe.
    pub(crate) fn reconcile_admissions(&mut self) -> Result<(), LedgerError> {
        let mut primary_evidence = BTreeMap::<[u8; 32], Vec<InputEvidence>>::new();
        for first in [true, false] {
            let mut after = None;
            loop {
                let page = self.admission_recovery_page(after, 32, first)?;
                if page.is_empty() {
                    break;
                }
                for input in &page {
                    if first {
                        if primary_evidence
                            .insert(input.prepared.txid, input.bundle.evidence.clone())
                            .is_some()
                        {
                            return Err(LedgerError::ContextMismatch);
                        }
                    } else if primary_evidence.get(&input.prepared.txid)
                        != Some(&input.bundle.evidence)
                    {
                        return Err(LedgerError::ContextMismatch);
                    }
                    // Most opens have no rollback. Validate exact stored
                    // receipt/material and avoid an unnecessary FULL SQLite
                    // commit for every historical Applied ticket.
                    if self.admission_projection_matches(input)? {
                        self.finish_admissions(&[input.prepared.ticket])?;
                        continue;
                    }
                    self.transaction(|tx| {
                        let p = &input.prepared;
                        let txid = p.txid;
                        let existed: bool = tx.query_row(
                            "SELECT EXISTS(SELECT 1 FROM motions WHERE txid=?1)",
                            [txid.as_slice()], |row| row.get(0),
                        )?;
                        if !existed {
                            if !first { return Err(LedgerError::ContextMismatch); }
                            let baseline = input.bundle.prior.as_ref().map_or(&input.bundle.psbt, |prior| &prior.psbt);
                            Self::sight(tx, input.bundle.projection_header(), baseline,
                                input.bundle.projection_source())?;
                            tx.execute("UPDATE motions SET intake_member=?2 WHERE txid=?1",
                                rusqlite::params![txid.as_slice(), input.bundle.projection_owner()])?;
                        }
                        let row: MotionRow = tx.query_row(
                            "SELECT psbt,memo,proposer_slot,replaces,intake_member,first_seen_from FROM motions WHERE txid=?1",
                            [txid.as_slice()],
                            |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)),
                        ).map_err(|_| LedgerError::ContextMismatch)?;
                        if first {
                            let header = input.bundle.projection_header();
                            let replaces = header.replaces
                                .map(|value| value.to_byte_array().to_vec());
                            if row.1 != header.memo
                                || row.2 != header.proposer_slot
                                || row.3 != replaces || row.4 != input.bundle.projection_owner()
                                || row.5 != input.bundle.projection_source().as_text() {
                                return Err(LedgerError::ContextMismatch);
                            }
                        }
                        let baseline = if let Some(prior) = &input.bundle.prior {
                            merge_protected_cells(&row.0, &prior.psbt)?
                        } else { row.0.clone() };
                        let merged = merge_protected_cells(&baseline, &input.bundle.psbt)?;
                        if merged != row.0 {
                            tx.execute("UPDATE motions SET psbt=?2 WHERE txid=?1",
                                rusqlite::params![txid.as_slice(),merged])?;
                        }
                        self.retain_artifact(tx, &input.bundle.artifact, 0)?;
                        self.retain_proposal_comment(
                            tx,
                            &Txid::from_byte_array(p.txid),
                            input.bundle.artifact.author,
                            p.logical_id,
                            &input.bundle.header.memo,
                        )?;
                        apply_receipts(tx, std::slice::from_ref(input))
                    })?;
                    self.finish_admissions(&[input.prepared.ticket])?;
                }
                after = page.last().map(|input| input.prepared.ticket);
            }
        }
        Ok(())
    }

    fn admission_projection_matches(&self, input: &ReceiptInput) -> Result<bool, LedgerError> {
        let p = &input.prepared;
        let receipt: Option<ReceiptRow> = self.store.connection
            .query_row(
                "SELECT generation,receipt_digest,txid,logical_id,owner,context FROM admission_receipts WHERE ticket=?1",
                [p.ticket.as_slice()],
                |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?,row.get(5)?)),
            ).optional()?;
        let Some((generation, digest, txid, logical_id, owner, context)) = receipt else {
            return Ok(false);
        };
        if generation != p.generation
            || digest != receipt_digest(p)
            || txid != p.txid
            || logical_id != p.logical_id
            || owner != p.owner
            || context != p.context
        {
            return Err(LedgerError::ContextMismatch);
        }
        let connection = &self.store.connection;
        input.material_matches(connection, input.read_motion(connection)?)
    }

    /// F3 committed the matching SQL receipt; append the protected Applied
    /// transition before reporting the arrival handled or exposing F1 work.
    pub(crate) fn finish_admissions(&mut self, tickets: &[TicketId]) -> Result<(), LedgerError> {
        for ticket in tickets {
            let entry = self.with_journal_index(|index| {
                index
                    .admission
                    .get(ticket)
                    .cloned()
                    .ok_or(LedgerError::ContextMismatch)
            })?;
            if entry.phase == Phase::Applied {
                continue;
            }
            if entry.phase != Phase::Prepared {
                return Err(LedgerError::ContextMismatch);
            }
            let expected = receipt_digest(&entry.prepared);
            let receipt: Option<Vec<u8>> = self.store.connection.query_row(
                "SELECT receipt_digest FROM admission_receipts WHERE ticket=?1 AND generation=?2",
                rusqlite::params![ticket.as_slice(),i64::try_from(entry.prepared.generation).map_err(|_| LedgerError::Capacity)?],
                |row| row.get(0),
            ).optional()?;
            if receipt.as_deref() != Some(expected.as_slice()) {
                return Err(LedgerError::ContextMismatch);
            }
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::Cut::AdmissionBeforeApplied.reached();
            let record = JournalRecord::Admission(Record::Applied {
                ticket: *ticket,
                generation: entry.prepared.generation,
                receipt_digest: expected,
            });
            self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
            #[cfg(any(test, feature = "test-support"))]
            crate::table::cut::Cut::AdmissionAfterApplied.reached();
        }
        Ok(())
    }

    /// After a durable local F2/decline or a verified terminal decision, turn
    /// unused local allowance into exact retained SQL cost. The caller must
    /// measure `retained_sql_bytes` from the committed local action rows; peer
    /// completion alone is not permission to clear a live promise.
    pub(crate) fn release_admission_credit(
        &mut self,
        txid: &Txid,
        retained_sql_bytes: u64,
    ) -> Result<bool, LedgerError> {
        let entry = self.with_journal_index(|index| {
            Ok(index
                .admission
                .primary_by_txid
                .get(&txid.to_byte_array())
                .and_then(|ticket| index.admission.get(ticket))
                .cloned())
        })?;
        let Some(entry) = entry else {
            return Ok(false);
        };
        if entry.phase != Phase::Applied
            || retained_sql_bytes > entry.prepared.local_reserved_charge.sql_bytes
        {
            return Err(LedgerError::ContextMismatch);
        }
        if entry.local_credit_released {
            return if entry.retained_local_sql_bytes == retained_sql_bytes {
                Ok(true)
            } else {
                Err(LedgerError::ContextMismatch)
            };
        }
        let record = JournalRecord::Admission(Record::CreditReleased {
            ticket: entry.prepared.ticket,
            generation: entry.prepared.generation,
            retained_sql_bytes,
        });
        self.reserve_journal_records(std::slice::from_ref(&record))?;
        self.append_journal_payload(&record.encode().ok_or(LedgerError::Capacity)?)?;
        Ok(true)
    }
}

/// Reconstruct only signature evidence previously admitted in an immutable
/// protected bundle. Keep first-held cells on overlap, never call generic
/// `Psbt::combine`, and refuse a different unsigned transaction.
fn merge_protected_cells(current: &[u8], carried: &[u8]) -> Result<Vec<u8>, LedgerError> {
    let mut held = Psbt::deserialize(current).map_err(|_| LedgerError::ContextMismatch)?;
    let original = Psbt::deserialize(carried).map_err(|_| LedgerError::ContextMismatch)?;
    if held.unsigned_tx != original.unsigned_tx
        || held.inputs.len() != original.inputs.len()
        || held.outputs.len() != original.outputs.len()
    {
        return Err(LedgerError::ContextMismatch);
    }
    for (destination, source) in held.inputs.iter_mut().zip(&original.inputs) {
        if destination.final_script_witness.is_none() && destination.final_script_sig.is_none() {
            for (key, signature) in &source.partial_sigs {
                destination.partial_sigs.entry(*key).or_insert(*signature);
            }
            for (key, signature) in &source.tap_script_sigs {
                destination
                    .tap_script_sigs
                    .entry(*key)
                    .or_insert(*signature);
            }
            if destination.tap_key_sig.is_none() {
                destination.tap_key_sig = source.tap_key_sig;
            }
            if destination.final_script_witness.is_none() {
                destination.final_script_witness = source.final_script_witness.clone();
            }
            if destination.final_script_sig.is_none() {
                destination.final_script_sig = source.final_script_sig.clone();
            }
        }
    }
    Ok(held.serialize())
}

fn load_receipt_input(
    blobs: &crate::store::signing_blobs::Blobs,
    prepared: Prepared,
) -> Result<ReceiptInput, LedgerError> {
    let encoded = blobs.read(&prepared.bundle)?;
    ReceiptInput::decode(prepared, &encoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
    use bitcoin::{absolute, transaction, Amount, ScriptBuf, Sequence, Transaction, TxIn, Witness};

    fn bundle(logical: u8, owner: u8) -> Bundle {
        let secp = Secp256k1::new();
        let pair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
        let outpoint = OutPoint {
            txid: Txid::from_byte_array([3; 32]),
            vout: 1,
        };
        let transaction = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let psbt = Psbt::from_unsigned_tx(transaction.clone())
            .unwrap()
            .serialize();
        let txid = transaction.compute_txid();
        Bundle {
            context: [9; 32],
            owner,
            header: Header {
                txid,
                memo: "rent".into(),
                proposer_slot: 1,
                replaces: None,
            },
            psbt,
            artifact: RetainedArtifact {
                logical_id: [logical; 32],
                author: XOnlyPublicKey::from_keypair(&pair).0,
                seal_json: b"synthetic authenticated seal".to_vec(),
                txid,
            },
            evidence: vec![InputEvidence::new(
                0,
                outpoint,
                TxOut {
                    value: Amount::from_sat(2_000),
                    script_pubkey: ScriptBuf::new(),
                },
                Keychain::External,
                0,
            )],
            protocol: ProtocolPlan::P2wsh,
            prior: None,
        }
    }

    fn bundle_spending(logical: u8, owner: u8, vout: u32) -> Bundle {
        let mut value = bundle(logical, owner);
        let mut transaction = Psbt::deserialize(&value.psbt).unwrap().unsigned_tx;
        transaction.input[0].previous_output.vout = vout;
        let txid = transaction.compute_txid();
        value.psbt = Psbt::from_unsigned_tx(transaction.clone())
            .unwrap()
            .serialize();
        value.header.txid = txid;
        value.artifact.txid = txid;
        value.evidence = vec![InputEvidence::new(
            0,
            transaction.input[0].previous_output,
            TxOut {
                value: Amount::from_sat(2_000),
                script_pubkey: ScriptBuf::new(),
            },
            Keychain::External,
            0,
        )];
        value
    }

    fn applied(index: &mut Index, p: &Prepared) {
        index
            .absorb(Record::Prepared(Box::new(p.clone())), 500)
            .unwrap();
        index
            .absorb(
                Record::Applied {
                    ticket: p.ticket,
                    generation: 1,
                    receipt_digest: receipt_digest(p),
                },
                200,
            )
            .unwrap();
    }

    /// S17: settlement returns every charge of the payment, an update
    /// ticket's author included, and only that payment's.
    #[test]
    fn settlement_returns_every_charge_of_the_payment_and_only_that_payment() {
        let settled = prepared(&bundle(1, 1), None);
        let update = prepared(&bundle(2, 2), Some(settled.ticket));
        let live = prepared(&bundle_spending(3, 1, 9), None);
        assert_ne!(settled.txid, live.txid);
        let mut index = Index::default();
        applied(&mut index, &settled);
        applied(&mut index, &update);
        applied(&mut index, &live);
        let mut live_only = Index::default();
        applied(&mut live_only, &live);
        index.settle(settled.txid).unwrap();
        assert_eq!(
            index.budget, live_only.budget,
            "only the live payment is still charged"
        );
        assert_eq!(index.reserved, live_only.reserved);
        assert_eq!(
            index.budget.journal.peer_by_seat[2], 0,
            "the update author's charge returned"
        );
        assert!(!index.primary_by_txid.contains_key(&settled.txid));
        assert!(index
            .entries
            .values()
            .all(|e| e.prepared.txid != settled.txid));
        index.validate().unwrap();
        index.settle(live.txid).unwrap();
        assert_eq!(index.budget, Budget::default());
        assert_eq!(index.reserved, 0);
        assert_eq!(index.members, Some(3), "the roster size stays pinned");
        assert_eq!(
            Index::from_snapshot(index.snapshot().unwrap()).unwrap(),
            index
        );
    }

    /// S17: a payment with unfinished admission work does not settle yet.
    #[test]
    fn settlement_waits_for_unfinished_admission_work() {
        let p = prepared(&bundle(7, 1), None);
        let mut index = Index::default();
        index
            .absorb(Record::Prepared(Box::new(p.clone())), 500)
            .unwrap();
        let before = index.clone();
        assert!(
            index.settle(p.txid).is_none(),
            "a prepared ticket still owes its application"
        );
        assert_eq!(index, before);
        index
            .absorb(
                Record::Aborted {
                    ticket: p.ticket,
                    generation: 1,
                    checked_dependency_head: [9; 32],
                },
                200,
            )
            .unwrap();
        assert!(
            index.settle(p.txid).is_none(),
            "an aborted ticket still owes its cleanup frame"
        );
        index
            .absorb(
                Record::Cleaned {
                    ticket: p.ticket,
                    generation: 1,
                },
                200,
            )
            .unwrap();
        index.settle(p.txid).unwrap();
        assert_eq!(
            index.budget,
            Budget::default(),
            "earlier aborted frames return too"
        );
        assert_eq!(index.reserved, 0);
    }

    /// S17: the local promise a first admission reserves returns at settlement.
    #[test]
    fn a_settled_first_admission_returns_its_unspent_local_promise() {
        let p = prepared(&bundle(8, 1), None);
        let mut index = Index::default();
        applied(&mut index, &p);
        assert!(index.budget.sql.total - index.budget.sql.peer_total >= LOCAL_SQL_CREDIT);
        index.settle(p.txid).unwrap();
        assert_eq!(index.budget.sql.total, 0);
        assert_eq!(index.budget.journal.total, 0);
    }

    /// S17: local SQL promises for the payment return; others stay.
    #[test]
    fn settlement_returns_local_promises_for_the_payment() {
        let mut index = Index::default();
        index
            .absorb(
                Record::LocalActionSqlReserved {
                    scope: [5; 32],
                    txid: [6; 32],
                    members: 3,
                    generation: 1,
                    bytes: 4_096,
                },
                200,
            )
            .unwrap();
        index
            .absorb(
                Record::LocalActionSqlReserved {
                    scope: [7; 32],
                    txid: [8; 32],
                    members: 3,
                    generation: 1,
                    bytes: 4_096,
                },
                200,
            )
            .unwrap();
        index.settle([6; 32]).unwrap();
        assert!(!index.local_actions.contains_key(&[5; 32]));
        assert!(index.local_actions.contains_key(&[7; 32]));
        assert_eq!(index.reserved, FRAME_CREDIT as usize);
        index.validate().unwrap();
    }

    fn prepared(value: &Bundle, primary: Option<TicketId>) -> Prepared {
        value.prepare([7; 32], 3, 1, primary, false).unwrap().0
    }

    #[test]
    fn protected_quorum_settles_psbt_growth_once_and_survives_checkpoint_and_sql_rollback() {
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x59);
                Some(())
            }
        }
        let root =
            std::env::temp_dir().join(format!("mdk-admission-growth-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let source = bundle(59, 1);
        let ticket = ledger
            .prepare_admission(
                source.context,
                source.owner,
                3,
                &source.header,
                &source.psbt,
                &source.artifact,
                &source.evidence,
                &source.protocol,
                false,
            )
            .unwrap();
        ledger.reconcile_admissions().unwrap();
        let before = ledger
            .with_journal_index(|index| Ok(index.admission.budget.sql.peer_total))
            .unwrap();
        let release = JournalRecord::Admission(Record::PeerSqlGrowthSettled {
            ticket,
            generation: 1,
            retained_psbt_bytes: source.psbt.len() as u16,
        });
        assert_eq!(
            ledger.reserve_journal_records(std::slice::from_ref(&release)),
            Err(LedgerError::ContextMismatch)
        );
        ledger
            .connection()
            .execute("UPDATE proposal_state SET quorum_complete=1", [])
            .unwrap();
        ledger.maintain_admission_credit(32).unwrap();
        assert_eq!(
            ledger
                .with_journal_index(|index| Ok(index.admission.budget.sql.peer_total))
                .unwrap(),
            before,
            "SQL alone cannot prove the growth promise is finished"
        );
        ledger
            .commit_lifecycle_records(&[crate::store::proposals::LifecycleJournal::Quorum {
                txid: source.header.txid.to_byte_array(),
            }])
            .unwrap();
        for _ in 0..3 {
            ledger.maintain_admission_credit(32).unwrap();
        }
        let after = ledger
            .with_journal_index(|index| Ok(index.admission.budget.sql.peer_total))
            .unwrap();
        assert_eq!(before - after, (MAX_PSBT_BYTES - source.psbt.len()) as u64);
        assert_eq!(
            ledger.reserve_journal_records(&[release]),
            Err(LedgerError::ContextMismatch),
            "settlement is one use"
        );
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let db = crate::store::sqlite::open(&layout.database).unwrap();
        db.execute("DELETE FROM proposal_comments", []).unwrap();
        db.execute("DELETE FROM admission_receipts", []).unwrap();
        db.execute("DELETE FROM retained_artifacts", []).unwrap();
        db.execute("DELETE FROM motions", []).unwrap();
        drop(db);
        let restored = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert_eq!(
            restored
                .with_journal_index(|index| Ok(index.admission.budget.sql.peer_total))
                .unwrap(),
            after
        );
        assert_eq!(
            restored.motion(&source.header.txid).unwrap().unwrap().psbt,
            source.psbt
        );
        assert!(!restored.has_signing_intent(&source.header.txid));
        drop(restored);
        crate::os::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn maximum_first_carrier_charge_covers_indexes_and_summary_growth() {
        use crate::socket::seams::Entropy;
        use crate::store::proposals::{MotionIndexUpdate, OriginTerms, ProposalControlUpdate};
        use crate::table::seams::StoreLayout;
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x49);
                Some(())
            }
        }
        let root =
            std::env::temp_dir().join(format!("mdk-admission-maximum-sql-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&root);
        crate::os::fs::create_dir_all(&root).unwrap();
        let layout = StoreLayout::beside(&root, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let mut source = bundle(49, 1);
        let mut psbt = Psbt::deserialize(&source.psbt).unwrap();
        let template = psbt.unsigned_tx.input[0].clone();
        psbt.unsigned_tx.input = (0..112)
            .map(|vout| {
                let mut input = template.clone();
                input.previous_output.vout = vout;
                input
            })
            .collect();
        psbt.inputs = vec![bitcoin::psbt::Input::default(); 112];
        source.evidence = psbt
            .unsigned_tx
            .input
            .iter()
            .enumerate()
            .map(|(position, input)| {
                InputEvidence::new(
                    position as u32,
                    input.previous_output,
                    TxOut {
                        value: Amount::from_sat(2_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                    Keychain::External,
                    0,
                )
            })
            .collect();
        source.header.txid = psbt.unsigned_tx.compute_txid();
        source.header.memo = "m".repeat(MAX_MEMO_BYTES);
        source.header.replaces = Some(Txid::from_byte_array([51; 32]));
        source.artifact.txid = source.header.txid;
        source.artifact.seal_json = vec![b'a'; MAX_SEAL_BYTES];
        source.psbt = psbt.serialize();
        let ticket = ledger
            .prepare_admission(
                source.context,
                source.owner,
                20,
                &source.header,
                &source.psbt,
                &source.artifact,
                &source.evidence,
                &source.protocol,
                false,
            )
            .unwrap();
        let charge = ledger.admission_receipt_inputs(&[ticket]).unwrap()[0]
            .prepared
            .peer_actual_charge
            .sql_bytes;
        let before =
            super::super::resource_usage::measured_sql_payload(ledger.connection()).unwrap();
        ledger.select_proposal_policy([7; 32]).unwrap();
        let control = ProposalControlUpdate {
            origin_carried: true,
            txid: source.header.txid,
            origin_slot: 1,
            origin: Some(OriginTerms {
                proof: vec![2; 166],
                terms_id: crate::table::proposal_lifecycle::payment_identity(
                    [7; 32],
                    source.header.txid,
                ),
                header_digest: crate::table::proposal_lifecycle::payment_identity(
                    [7; 32],
                    source.header.txid,
                ),
            }),
            declines: vec![],
            now: 100,
            members: 20,
            threshold: 2,
            my_slot: 0,
            artifact: None,
        };
        let index = MotionIndexUpdate {
            txid: source.header.txid,
            inputs: source
                .evidence
                .iter()
                .map(InputEvidence::outpoint)
                .collect(),
            amount_sat: Some(1_000),
            recipient: Some("r".repeat(512)),
            signatures: 0,
            threshold: 2,
            own_cells: false,
            own_complete: false,
            quorum_complete: false,
            details_available: true,
            summary: Some(vec![0; 4096]),
            recovered_authorization: None,
        };
        let sighting = super::super::Sighting {
            header: &source.header,
            psbt: &source.psbt,
            signing_complete: false,
        };
        ledger
            .commit_inbound(super::super::CommitBatch {
                sighted: &[sighting],
                seen: &[[3; 32]],
                cursor: Some(("table", 100)),
                artifacts: std::slice::from_ref(&source.artifact),
                controls: std::slice::from_ref(&control),
                indices: &[index],
                introducers: BTreeMap::from([(source.header.txid, 1)]),
                tickets: &[ticket],
                ..Default::default()
            })
            .unwrap();
        let copies: u64 = ledger
            .connection()
            .query_row("SELECT COUNT(*) FROM proposal_control_artifacts", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(
            copies, 0,
            "a PSBT already carries its origin and needs no duplicate control seal"
        );
        let after =
            super::super::resource_usage::measured_sql_payload(ledger.connection()).unwrap();
        let promised_growth = (MAX_PSBT_BYTES - source.psbt.len()) as u64;
        assert!(after - before + promised_growth <= charge,
            "charge {charge} must cover measured SQL {} plus promised PSBT growth {promised_growth}", after-before);
        // A separate complete lifecycle carrier does require two retained
        // seal copies and up to one indexed refusal row per formed member.
        let mut second_artifact = source.artifact.clone();
        second_artifact.logical_id = [50; 32];
        second_artifact.seal_json = vec![b'b'; MAX_SEAL_BYTES];
        let proofs = (0u8..20).map(|slot| vec![slot; 135]).collect::<Vec<_>>();
        let mut second = control;
        second.origin_carried = false;
        second.declines = proofs
            .iter()
            .enumerate()
            .map(|(slot, proof)| crate::store::proposals::DeclineProof {
                slot: slot as u8,
                proof: proof.clone(),
            })
            .collect();
        second.artifact = Some(second_artifact.clone());
        second.now = 101;
        let claim = super::super::resource_usage::PeerSqlCharge {
            id: second_artifact.logical_id,
            owner: 1,
            bytes: super::super::resource_usage::peer_control_sql_charge(MAX_SEAL_BYTES, &proofs)
                .unwrap(),
        };
        assert!(ledger.preflight_peer_sql_charge(&claim, &[], 20).unwrap());
        ledger
            .commit_inbound(super::super::CommitBatch {
                seen: &[[4; 32]],
                cursor: Some(("table", 101)),
                controls: &[second],
                peer_sql_charges: std::slice::from_ref(&claim),
                ..Default::default()
            })
            .unwrap();
        let copies: u64 = ledger
            .connection()
            .query_row("SELECT COUNT(*) FROM proposal_control_artifacts", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(copies, 1);
        let after_control =
            super::super::resource_usage::measured_sql_payload(ledger.connection()).unwrap();
        assert!(
            after_control - after <= claim.bytes,
            "control charge {} must cover both archives and all twenty proof rows: {}",
            claim.bytes,
            after_control - after
        );
        drop(ledger);
        crate::os::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn admission_record_keeps_room_for_a_full_fixed_manifest_and_its_evidence() {
        let mut p = prepared(&bundle(4, 1), None);
        // A whole maximum session is larger than the old evidence blob once
        // its PSBT, signed carrier and resolved coins are included.
        p.bundle.length = (crate::motion::sign_protocol::MAX_OBJECT_BYTES
            + MAX_PSBT_BYTES
            + MAX_SEAL_BYTES
            + 4096) as u32;
        p.peer_actual_charge.blob_bytes = u64::from(p.bundle.length) + 4096;
        assert!(p.bundle.length as usize > 256 * 1024);
        assert!(p.valid());
        let record = JournalRecord::Admission(Record::Prepared(Box::new(p.clone())));
        assert_eq!(
            JournalRecord::decode(&record.encode().unwrap()),
            Some(record)
        );
        p.bundle.length = (Kind::AdmissionEvidence.limit() + 1) as u32;
        p.peer_actual_charge.blob_bytes = u64::from(p.bundle.length) + 4096;
        assert!(!p.valid());
    }

    #[test]
    fn canonical_bundle_roundtrip_rejects_trailing_and_changed_bytes() {
        let value = bundle(4, 1);
        let bytes = value.encode().unwrap();
        assert_eq!(Bundle::decode(&bytes).unwrap().0, value);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Bundle::decode(&trailing).is_err());
        let mut corrupt = bytes;
        corrupt[0] ^= 1;
        assert!(Bundle::decode(&corrupt).is_err());
        let bytes = value.encode().unwrap();
        let mut d = Decoder::new(&bytes);
        assert_eq!(d.array().unwrap(), Some(9));
        for _ in 0..7 {
            d.skip().unwrap();
        }
        let start = d.position();
        d.skip().unwrap();
        let end = d.position();
        for kind in [1u8, 2] {
            let mut old = Encoder::new(Vec::new());
            old.array(if kind == 1 { 3 } else { 6 })
                .unwrap()
                .u8(kind)
                .unwrap()
                .bytes(&[8; 32])
                .unwrap()
                .bytes(b"retired baseline")
                .unwrap();
            if kind == 2 {
                old.bytes(&[9; 32]).unwrap().null().unwrap().u8(1).unwrap();
            }
            let mut retired = bytes[..start].to_vec();
            retired.extend(old.into_writer());
            retired.extend(&bytes[end..]);
            assert!(Bundle::decode(&retired).is_err());
        }
    }

    #[test]
    fn current_bundle_roundtrip_preserves_distinct_prior_header_fields() {
        for mut value in [bundle(4, 1), fixed_manifest_bundle(4)] {
            value.header.replaces = Some(Txid::from_byte_array([5; 32]));
            let mut prior_header = value.header.clone();
            prior_header.proposer_slot = 2;
            prior_header.memo = "local draft".into();
            prior_header.replaces = None;
            value.prior = Some(PriorMotion {
                header: prior_header,
                psbt: value.psbt.clone(),
                intake_member: 0,
                source: crate::motion::header::FirstSeenFrom::Mine,
            });
            let bytes = value.encode().unwrap();
            let (decoded, _) = Bundle::decode(&bytes).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(decoded.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn receipt_decode_preserves_every_existing_prepared_binding() {
        let source = bundle(4, 1);
        let bytes = source.encode().unwrap();
        let original = prepared(&source, None);
        let decoded = ReceiptInput::decode(original.clone(), &bytes).unwrap();
        assert_eq!(decoded.bundle, source);

        type PreparedChange = (&'static str, fn(&mut Prepared));
        let alterations: [PreparedChange; 14] = [
            ("request", |p| p.request_digest[0] ^= 1),
            ("ticket", |p| p.ticket[0] ^= 1),
            ("history", |p| p.history[0] ^= 1),
            ("context", |p| p.context[0] ^= 1),
            ("owner", |p| p.owner ^= 1),
            ("transaction", |p| p.txid[0] ^= 1),
            ("logical id", |p| p.logical_id[0] ^= 1),
            ("author", |p| p.author[0] ^= 1),
            ("memo length", |p| p.memo_len += 1),
            ("PSBT length", |p| p.psbt_len += 1),
            ("input count", |p| p.input_count += 1),
            ("seal length", |p| p.seal_len += 1),
            ("blob digest", |p| p.bundle.digest[0] ^= 1),
            ("blob length", |p| p.bundle.length += 1),
        ];
        for (name, change) in alterations {
            let mut changed = original.clone();
            change(&mut changed);
            assert!(
                ReceiptInput::decode(changed, &bytes).is_err(),
                "read verification: {name}"
            );
        }
    }

    #[test]
    fn receipt_decode_rejects_changed_body_and_noncanonical_bytes() {
        let source = bundle(4, 1);
        let bytes = source.encode().unwrap();
        let original = prepared(&source, None);
        let mut changed = source.clone();
        changed.header.memo = "changed".into();
        assert!(ReceiptInput::decode(original.clone(), &changed.encode().unwrap()).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(ReceiptInput::decode(original.clone(), &trailing).is_err());
        assert!(ReceiptInput::decode(original.clone(), &bytes[..bytes.len() - 1]).is_err());
        // Version 3 has a canonical one-byte CBOR encoding; the two-byte form
        // has the same value but must never become a different accepted body.
        assert_eq!(&bytes[..2], &[0x89, 3]);
        let mut noncanonical = vec![0x89, 0x18, 3];
        noncanonical.extend_from_slice(&bytes[2..]);
        // Match the raw commitments so rejection must come from the canonical
        // decoder, rather than a request/body digest mismatch.
        let mut matched = original;
        matched.request_digest = request_digest(&noncanonical);
        matched.bundle =
            admission_blob(matched.history, matched.ticket, &noncanonical).unwrap().0;
        assert!(ReceiptInput::decode(matched, &noncanonical).is_err());
    }

    fn fixed_manifest_bundle(logical: u8) -> Bundle {
        use crate::motion::nonce_window::{Descriptor, Offer, Scheme, Scope};
        use crate::motion::sign_protocol::{Group, Input, Manifest, Proposal};
        use crate::motion::signing_layout::NonceRef;
        let mut source = bundle(logical, 1);
        // This fixture exercises canonical public extraction, not admission or
        // private signing. Member tests below use actual authenticated offers.
        let manifest = Manifest {
            proposal: Proposal {
                proposer: source.owner,
                psbt: source.psbt.clone(),
                origin_stamp: vec![1],
                memo: format!("original {logical}"),
                replaces: None,
            },
            offers: vec![Offer {
                descriptor: Descriptor {
                    scope: Scope {
                        wallet: [1; 32],
                        configuration: [2; 32],
                        owner: source.artifact.author.serialize(),
                        proposer: source.owner,
                        scheme: Scheme::Musig2,
                    },
                    installation: [3; 32],
                    generation: 1,
                    salt: [4; 32],
                    count: 1,
                },
                nonces: vec![[0; 66]],
                signature: [0; 64],
            }
            .into()],
            groups: vec![Group {
                mask: 3,
                inputs: vec![Input {
                    others: vec![NonceRef { offer: 0, index: 0 }],
                    proposer_nonce: [0; 66],
                    proposer_partial: [0; 32],
                }],
            }],
        };
        source.protocol = ProtocolPlan::Fixed {
            manifest: manifest.encode().unwrap(),
        };
        source
    }

    #[test]
    fn admission_receipt_binds_the_protocol_and_exact_manifest() {
        let source = fixed_manifest_bundle(4);
        let bytes = source.encode().unwrap();
        let mut wrong = prepared(&source, None);
        wrong.fixed_manifest.as_mut().unwrap()[0] ^= 1;
        assert!(ReceiptInput::decode(wrong, &bytes).is_err());

        let source = bundle(4, 1);
        let bytes = source.encode().unwrap();
        let mut wrong = prepared(&source, None);
        wrong.fixed_completion = true;
        assert!(ReceiptInput::decode(wrong, &bytes).is_err());
    }

    #[test]
    fn manifest_decode_cache_rechecks_exact_prepared_and_current_bytes() {
        let source = fixed_manifest_bundle(4);
        let bytes = source.encode().unwrap();
        let original = prepared(&source, None);
        let ProtocolPlan::Fixed { manifest } = &source.protocol else {
            unreachable!()
        };
        let cache = ManifestDecodeCache::default();
        assert_eq!(
            cache.load(original.clone(), bytes.clone()).unwrap(),
            *manifest
        );
        assert_eq!(
            cache.load(original.clone(), bytes.clone()).unwrap(),
            *manifest
        );
        type Change = (&'static str, fn(&mut Prepared));
        let changes: [Change; 14] = [
            ("request", |p| p.request_digest[0] ^= 1),
            ("ticket", |p| p.ticket[0] ^= 1),
            ("history", |p| p.history[0] ^= 1),
            ("context", |p| p.context[0] ^= 1),
            ("owner", |p| p.owner ^= 1),
            ("transaction", |p| p.txid[0] ^= 1),
            ("logical id", |p| p.logical_id[0] ^= 1),
            ("author", |p| p.author[0] ^= 1),
            ("memo length", |p| p.memo_len += 1),
            ("PSBT length", |p| p.psbt_len += 1),
            ("input count", |p| p.input_count += 1),
            ("seal length", |p| p.seal_len += 1),
            ("blob digest", |p| p.bundle.digest[0] ^= 1),
            ("blob length", |p| p.bundle.length += 1),
        ];
        for (name, change) in changes {
            let mut changed = original.clone();
            change(&mut changed);
            assert!(cache.load(changed, bytes.clone()).is_err(), "{name}");
        }
        let mut corrupt = bytes.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        for changed in [corrupt, bytes[..bytes.len() - 1].to_vec(), {
            let mut trailing = bytes.clone();
            trailing.push(0);
            trailing
        }] {
            assert!(cache.load(original.clone(), changed).is_err());
        }
        // Even matching protected raw commitments cannot admit a different,
        // noncanonical encoding after a canonical entry has warmed the cache.
        let mut noncanonical = vec![0x89, 0x18, 3];
        noncanonical.extend_from_slice(&bytes[2..]);
        let mut matched = original.clone();
        matched.request_digest = request_digest(&noncanonical);
        matched.bundle =
            admission_blob(matched.history, matched.ticket, &noncanonical).unwrap().0;
        assert!(cache.load(matched, noncanonical).is_err());
        assert_eq!(cache.load(original, bytes).unwrap(), *manifest);
    }

    #[test]
    fn manifest_decode_cache_keeps_one_entry_per_admission_and_never_reuses_other_scope() {
        let source = fixed_manifest_bundle(5);
        let bytes = source.encode().unwrap();
        let original = prepared(&source, None);
        let cache = ManifestDecodeCache::default();
        let first = cache.load(original.clone(), bytes.clone()).unwrap();
        let mut wrong_manifest = original.clone();
        wrong_manifest.fixed_manifest = Some([99; 32]);
        let cold = ManifestDecodeCache::default();
        assert!(cache.load(wrong_manifest.clone(), bytes.clone()).is_err());
        assert!(cold.load(wrong_manifest, bytes.clone()).is_err());

        // The two valid generations have distinct entries for identical bytes.
        let mut changed = original.clone();
        changed.generation += 1;
        assert_eq!(
            cache.load(changed.clone(), bytes.clone()).unwrap(),
            cold.load(changed.clone(), bytes.clone()).unwrap()
        );
        assert_eq!(cache.0.borrow().front().unwrap().prepared, changed);
        let other = fixed_manifest_bundle(6);
        let other_bytes = other.encode().unwrap();
        let other_prepared = prepared(&other, None);
        let second = cache
            .load(other_prepared.clone(), other_bytes.clone())
            .unwrap();
        assert_ne!(first, second);
        {
            let entries = cache.0.borrow();
            let entry = entries.front().unwrap();
            assert_eq!(entry.prepared, other_prepared);
            assert_eq!(
                entry.encoded_digest,
                sha256::Hash::hash(&other_bytes).to_byte_array()
            );
            assert_eq!(entries.len(), 3, "one entry per admission");
        }
        // Reading the admissions in turn, as a scan does, decodes nothing
        // once each has been read.
        let before = BUNDLE_DECODES.with(std::cell::Cell::get);
        for _ in 0..3 {
            assert_eq!(cache.load(original.clone(), bytes.clone()).unwrap(), first);
            assert_eq!(
                cache
                    .load(other_prepared.clone(), other_bytes.clone())
                    .unwrap(),
                second
            );
            cache.load(changed.clone(), bytes.clone()).unwrap();
        }
        assert_eq!(BUNDLE_DECODES.with(std::cell::Cell::get), before);
        // Reopening (a new empty cache) and eviction preserve the exact bytes.
        assert_eq!(
            ManifestDecodeCache::default()
                .load(original.clone(), bytes.clone())
                .unwrap(),
            first
        );
        assert_eq!(cache.load(original, bytes).unwrap(), first);
        let non_fixed = bundle(7, 1);
        assert!(cache
            .load(prepared(&non_fixed, None), non_fixed.encode().unwrap())
            .is_err());
    }

    #[test]
    fn first_ticket_pins_owner_and_later_author_gets_only_actual_charge() {
        let first = prepared(&bundle(4, 1), None);
        let mut index = Index::default();
        index
            .absorb(Record::Prepared(Box::new(first.clone())), 500)
            .unwrap();
        assert_eq!(
            index.reserved as u64,
            FRAME_CREDIT + first_control_credit(3).unwrap()
        );
        assert_eq!(index.primary_by_txid.get(&first.txid), Some(&first.ticket));
        assert_eq!(
            index.budget.sql.peer_by_seat[1],
            first.peer_actual_charge.sql_bytes
        );
        assert_eq!(index.budget.sql.peer_by_seat[2], 0);
        assert!(index.budget.sql.total >= LOCAL_SQL_CREDIT);
        index
            .absorb(
                Record::Applied {
                    ticket: first.ticket,
                    generation: 1,
                    receipt_digest: receipt_digest(&first),
                },
                200,
            )
            .unwrap();
        let before_effect = index.reserved;
        index.effect(first.ticket, first.txid, 300).unwrap();
        assert_eq!(index.reserved, before_effect - 300);
        assert!(index.effect(first.ticket, [0xff; 32], 100).is_none());
        index
            .absorb(
                Record::CreditReleased {
                    ticket: first.ticket,
                    generation: 1,
                    retained_sql_bytes: 12_000,
                },
                150,
            )
            .unwrap();
        assert_eq!(index.reserved, 0);
        assert_eq!(
            index.budget.sql.peer_by_seat[1],
            first.peer_actual_charge.sql_bytes
        );
        assert_eq!(index.budget.sql.total - index.budget.sql.peer_total, 12_000);
        assert_eq!(
            index.budget.journal.total - index.budget.journal.peer_total,
            450
        );

        let update = prepared(&bundle(5, 2), Some(first.ticket));
        assert_eq!(update.txid, first.txid);
        assert_eq!(update.local_reserved_charge, Charge::default());
        index
            .absorb(Record::Prepared(Box::new(update.clone())), 500)
            .unwrap();
        assert_eq!(
            index.budget.sql.peer_by_seat[1],
            first.peer_actual_charge.sql_bytes
        );
        assert_eq!(
            index.budget.sql.peer_by_seat[2],
            update.peer_actual_charge.sql_bytes
        );
        index
            .absorb(
                Record::Applied {
                    ticket: update.ticket,
                    generation: 1,
                    receipt_digest: receipt_digest(&update),
                },
                200,
            )
            .unwrap();
        assert_eq!(index.reserved, 0);
        index.validate().unwrap();
    }

    #[test]
    fn sql_settlement_keeps_future_control_frames_until_terminal_release() {
        let first = prepared(&bundle(41, 1), None);
        let mut index = Index::default();
        index
            .absorb(Record::Prepared(Box::new(first.clone())), 500)
            .unwrap();
        index
            .absorb(
                Record::Applied {
                    ticket: first.ticket,
                    generation: 1,
                    receipt_digest: receipt_digest(&first),
                },
                200,
            )
            .unwrap();
        let before = index.reserved;
        index
            .absorb(
                Record::LocalSqlSettled {
                    ticket: first.ticket,
                    generation: 1,
                    retained_sql_bytes: 16_384,
                },
                150,
            )
            .unwrap();
        assert_eq!(index.reserved, before - 150);
        assert_eq!(index.budget.sql.total - index.budget.sql.peer_total, 16_384);
        assert_eq!(
            index.budget.journal.total - index.budget.journal.peer_total,
            first.local_reserved_charge.journal_bytes
        );
        assert!(index.entries[&first.ticket].remaining_control_credit >= FRAME_CREDIT as usize);
        index.effect(first.ticket, first.txid, 200).unwrap();
        assert!(index
            .absorb(
                Record::LocalSqlSettled {
                    ticket: first.ticket,
                    generation: 1,
                    retained_sql_bytes: 16_384,
                },
                150
            )
            .is_none());
        index
            .absorb(
                Record::CreditReleased {
                    ticket: first.ticket,
                    generation: 1,
                    retained_sql_bytes: 16_384,
                },
                150,
            )
            .unwrap();
        assert_eq!(index.reserved, 0);
        assert_eq!(index.budget.sql.total - index.budget.sql.peer_total, 16_384);
        index.validate().unwrap();
    }

    #[test]
    fn local_author_reserve_survives_f1_and_settles_only_after_durable_result() {
        assert_eq!(LOCAL_ACTION_SQL_RESERVE, 286_720);
        let txid = [61; 32];
        let scope = [62; 32];
        let mut index = Index::default();
        index
            .absorb(
                Record::LocalActionSqlReserved {
                    scope,
                    txid,
                    members: 3,
                    generation: 1,
                    bytes: LOCAL_ACTION_SQL_RESERVE,
                },
                200,
            )
            .unwrap();
        let second_scope = [63; 32];
        index
            .absorb(
                Record::LocalActionSqlReserved {
                    scope: second_scope,
                    txid,
                    members: 3,
                    generation: 1,
                    bytes: LOCAL_ACTION_SQL_RESERVE,
                },
                200,
            )
            .unwrap();
        assert_eq!(index.budget.sql.total, 2 * LOCAL_ACTION_SQL_RESERVE);
        assert_eq!(index.budget.journal.total, 2 * FRAME_CREDIT);
        assert_eq!(index.reserved as u64, 2 * FRAME_CREDIT);
        index.validate().unwrap();
        index
            .absorb(
                Record::LocalActionSqlSettled {
                    scope,
                    generation: 1,
                    retained_bytes: 100_000,
                },
                150,
            )
            .unwrap();
        assert_eq!(
            index.budget.sql.total, LOCAL_ACTION_SQL_RESERVE,
            "the other execution still holds its independent F2 promise"
        );
        assert_eq!(index.budget.journal.total, FRAME_CREDIT + 150);
        assert_eq!(index.reserved as u64, FRAME_CREDIT);
        assert!(index
            .absorb(
                Record::LocalActionSqlSettled {
                    scope,
                    generation: 1,
                    retained_bytes: 100_000,
                },
                150
            )
            .is_none());
        index
            .absorb(
                Record::LocalActionSqlReserved {
                    scope,
                    txid,
                    members: 3,
                    generation: 2,
                    bytes: LOCAL_ACTION_SQL_RESERVE,
                },
                200,
            )
            .unwrap();
        assert_eq!(index.budget.journal.total, 150 + 2 * FRAME_CREDIT);
        index.validate().unwrap();
        let snapshot = index.snapshot().unwrap();
        assert_eq!(Index::from_snapshot(snapshot), Some(index));
    }

    #[test]
    fn abort_keeps_cleanup_credit_and_retries_only_exact_after_cleaning() {
        let first = prepared(&bundle(6, 1), None);
        let mut index = Index::default();
        index
            .absorb(Record::Prepared(Box::new(first.clone())), 500)
            .unwrap();
        index
            .absorb(
                Record::Aborted {
                    ticket: first.ticket,
                    generation: 1,
                    checked_dependency_head: [8; 32],
                },
                200,
            )
            .unwrap();
        assert_eq!(index.reserved as u64, FRAME_CREDIT);
        assert!(index.live_refs().contains(&first.bundle));
        let mut retry = first.clone();
        retry.generation = 2;
        assert!(index
            .absorb(Record::Prepared(Box::new(retry.clone())), 500)
            .is_none());
        index
            .absorb(
                Record::Cleaned {
                    ticket: first.ticket,
                    generation: 1,
                },
                200,
            )
            .unwrap();
        assert_eq!(index.reserved, 0);
        assert!(!index.live_refs().contains(&first.bundle));
        let before_retry = index.clone();
        let mut different_request = retry.clone();
        different_request.request_digest[0] ^= 1;
        assert!(index
            .absorb(Record::Prepared(Box::new(different_request)), 500)
            .is_none());
        assert_eq!(index, before_retry);

        index
            .absorb(Record::Prepared(Box::new(retry)), 500)
            .unwrap();
        index.validate().unwrap();
    }

    #[test]
    fn prepared_f3_effect_consumes_prepaid_credit_and_prevents_abort() {
        let first = prepared(&bundle(7, 1), None);
        let mut index = Index::default();
        index
            .absorb(Record::Prepared(Box::new(first.clone())), 500)
            .unwrap();
        let before = index.reserved;
        index.effect(first.ticket, first.txid, 240).unwrap();
        assert_eq!(index.reserved, before - 240);
        assert!(index
            .absorb(
                Record::Aborted {
                    ticket: first.ticket,
                    generation: 1,
                    checked_dependency_head: [8; 32],
                },
                200
            )
            .is_none());
        index.validate().unwrap();
        index
            .absorb(
                Record::Applied {
                    ticket: first.ticket,
                    generation: 1,
                    receipt_digest: receipt_digest(&first),
                },
                180,
            )
            .unwrap();
        index
            .absorb(
                Record::CreditReleased {
                    ticket: first.ticket,
                    generation: 1,
                    retained_sql_bytes: 0,
                },
                140,
            )
            .unwrap();
        assert_eq!(
            index.budget.journal.total - index.budget.journal.peer_total,
            380
        );
        index.validate().unwrap();
    }

    #[test]
    fn protected_cell_replay_adds_new_keys_without_replacing_first_held_signature() {
        use bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey};
        let secp = Secp256k1::new();
        let first_key = SecretKey::from_slice(&[1; 32]).unwrap();
        let second_key = SecretKey::from_slice(&[2; 32]).unwrap();
        let first_public =
            bitcoin::PublicKey::new(SecpPublicKey::from_secret_key(&secp, &first_key));
        let second_public =
            bitcoin::PublicKey::new(SecpPublicKey::from_secret_key(&secp, &second_key));
        let baseline = Psbt::deserialize(&bundle(33, 1).psbt).unwrap();
        let mut held = baseline.clone();
        let kept = bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest([1; 32]), &first_key),
        );
        held.inputs[0].partial_sigs.insert(first_public, kept);
        let mut arrival = baseline;
        let alternate = bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest([2; 32]), &first_key),
        );
        let added = bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest([3; 32]), &second_key),
        );
        arrival.inputs[0]
            .partial_sigs
            .insert(first_public, alternate);
        arrival.inputs[0].partial_sigs.insert(second_public, added);
        let merged = Psbt::deserialize(
            &merge_protected_cells(&held.serialize(), &arrival.serialize()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            merged.inputs[0].partial_sigs.get(&first_public),
            Some(&kept)
        );
        assert_eq!(
            merged.inputs[0].partial_sigs.get(&second_public),
            Some(&added)
        );
        assert!(carrier_cells_preserved(
            &merged.inputs[0],
            &arrival.inputs[0]
        ));
    }

    #[test]
    fn ledger_stages_exact_bundle_before_any_sql_admission_receipt() {
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x27);
                Some(())
            }
        }
        let home =
            std::env::temp_dir().join(format!("mdk-admission-staging-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&home);
        crate::os::fs::create_dir(&home).unwrap();
        let layout = StoreLayout::beside(&home, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let source = bundle(21, 1);
        let ticket = ledger
            .prepare_admission(
                source.context,
                source.owner,
                3,
                &source.header,
                &source.psbt,
                &source.artifact,
                &source.evidence,
                &source.protocol,
                false,
            )
            .unwrap();
        let prepared = ledger
            .with_journal_index(|index| Ok(index.admission.get(&ticket).unwrap().prepared.clone()))
            .unwrap();
        assert_eq!(
            prepared.request_digest,
            request_digest(&source.encode().unwrap())
        );
        assert_eq!(
            ledger
                .signing_blobs(false)
                .unwrap()
                .read(&prepared.bundle)
                .unwrap(),
            source.encode().unwrap()
        );
        let receipts: u64 = ledger
            .connection()
            .query_row("SELECT COUNT(*) FROM admission_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(receipts, 0, "F3 has not yet applied this protected ticket");
        let inputs = ledger.admission_receipt_inputs(&[ticket]).unwrap();
        ledger
            .transaction(|tx| {
                Ledger::sight(
                    tx,
                    &source.header,
                    &source.psbt,
                    crate::motion::header::FirstSeenFrom::Peer,
                )?;
                ledger.retain_artifact(tx, &source.artifact, 0)?;
                apply_receipts(tx, &inputs)
            })
            .unwrap();
        ledger.finish_admissions(&[ticket]).unwrap();
        assert_eq!(
            ledger
                .with_journal_index(|index| Ok(index.admission.get(&ticket).unwrap().phase))
                .unwrap(),
            Phase::Applied
        );
        // Restore can reconstruct absent rows. Committing a new receipt requires
        // every row to exist. A conflicting original fails either operation.
        assert!(ledger.admission_projection_matches(&inputs[0]).unwrap());
        for (mutation, expected_on_restore) in [
            ("DELETE FROM retained_artifacts", Ok(false)),
            ("UPDATE retained_artifacts SET seal_json=X'00'", Err(LedgerError::ContextMismatch)),
            ("UPDATE motions SET memo='different'", Err(LedgerError::ContextMismatch)),
            ("UPDATE motions SET psbt=X'00'", Err(LedgerError::ContextMismatch)),
        ] {
            let tx = ledger.connection().unchecked_transaction().unwrap();
            tx.execute(mutation, []).unwrap();
            let changes = tx.total_changes();
            assert_eq!(ledger.admission_projection_matches(&inputs[0]), expected_on_restore);
            assert_eq!(apply_receipts(&tx, &inputs), Err(LedgerError::ContextMismatch));
            assert_eq!(tx.total_changes(), changes);
            tx.rollback().unwrap();
        }
        assert!(ledger.admission_projection_matches(&inputs[0]).unwrap());
        // A different outer relay wrap of the same verified inner seal is the
        // exact same ticket, and its SQL receipt is idempotent.
        assert_eq!(
            ledger
                .prepare_admission(
                    source.context,
                    source.owner,
                    3,
                    &source.header,
                    &source.psbt,
                    &source.artifact,
                    &source.evidence,
                    &ProtocolPlan::FixedCompletion,
                    false,
                )
                .unwrap(),
            ticket
        );
        let repeat = ledger.admission_receipt_inputs(&[ticket]).unwrap();
        ledger
            .transaction(|tx| apply_receipts(tx, &repeat))
            .unwrap();
        ledger.finish_admissions(&[ticket]).unwrap();
        // Once a durable local result has finished delivery, SQL future
        // allowance settles without spending later control-journal credit.
        ledger
            .connection()
            .execute(
                "UPDATE motions SET signed_by_me_at=123 WHERE txid=?1",
                [source.header.txid.to_byte_array().as_slice()],
            )
            .unwrap();
        ledger
            .connection()
            .execute(
                "UPDATE proposal_state SET own_cells=1,own_complete=1 WHERE txid=?1",
                [source.header.txid.to_byte_array().as_slice()],
            )
            .unwrap();
        assert_eq!(ledger.maintain_admission_credit(32).unwrap(), 1);
        let settled = ledger
            .with_journal_index(|index| Ok(index.admission.get(&ticket).unwrap().clone()))
            .unwrap();
        assert!(settled.local_sql_settled);
        assert!(!settled.local_credit_released);
        assert!(settled.remaining_control_credit >= FRAME_CREDIT as usize);
        ledger
            .connection()
            .execute(
                "UPDATE proposal_state SET closed_declines=1 WHERE txid=?1",
                [source.header.txid.to_byte_array().as_slice()],
            )
            .unwrap();
        // The volatile bounded cursor first reaches the end, then wraps.
        assert_eq!(ledger.maintain_admission_credit(32).unwrap(), 0);
        assert_eq!(ledger.maintain_admission_credit(32).unwrap(), 1);
        assert!(ledger
            .with_journal_index(|index| Ok(index
                .admission
                .get(&ticket)
                .unwrap()
                .local_credit_released))
            .unwrap());
        drop(ledger);
        let reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert!(reopened
            .with_journal_index(|index| Ok(index.admission.get(&ticket).is_some()))
            .unwrap());
        drop(reopened);
        crate::os::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn protected_primary_restores_missing_sql_without_re_signing() {
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x28);
                Some(())
            }
        }
        let home =
            std::env::temp_dir().join(format!("mdk-admission-sql-rollback-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&home);
        crate::os::fs::create_dir(&home).unwrap();
        let layout = StoreLayout::beside(&home, "table");
        let source = bundle(25, 1);
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let ticket = ledger
            .prepare_admission(
                source.context,
                source.owner,
                3,
                &source.header,
                &source.psbt,
                &source.artifact,
                &source.evidence,
                &source.protocol,
                false,
            )
            .unwrap();
        let inputs = ledger.admission_receipt_inputs(&[ticket]).unwrap();
        ledger
            .transaction(|tx| {
                Ledger::sight(
                    tx,
                    &source.header,
                    &source.psbt,
                    crate::motion::header::FirstSeenFrom::Peer,
                )?;
                ledger.retain_artifact(tx, &source.artifact, 0)?;
                apply_receipts(tx, &inputs)
            })
            .unwrap();
        ledger.finish_admissions(&[ticket]).unwrap();
        drop(ledger);
        // A database-only rollback can lose these SQL projections while the
        // protected journal and immutable AdmissionEvidence blob stay current.
        let db = crate::store::sqlite::open(&layout.database).unwrap();
        db.execute("DELETE FROM admission_receipts", []).unwrap();
        db.execute("DELETE FROM retained_artifacts", []).unwrap();
        db.execute("DELETE FROM motions", []).unwrap();
        drop(db);
        let mut reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        reopened.reconcile_admissions().unwrap();
        let restored: u64 = reopened
            .connection()
            .query_row("SELECT COUNT(*) FROM admission_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(restored, 1);
        let held = reopened.motion(&source.header.txid).unwrap().unwrap();
        assert_eq!(held.header, source.header);
        assert_eq!(held.psbt, source.psbt);
        assert_eq!(
            reopened
                .with_journal_index(|index| Ok(index.admission.get(&ticket).unwrap().phase))
                .unwrap(),
            Phase::Applied
        );
        drop(reopened);
        crate::os::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn first_protected_peer_update_preserves_existing_local_or_legacy_origin_after_rollback() {
        use crate::motion::header::FirstSeenFrom;
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        use bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey};
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x39);
                Some(())
            }
        }
        for source in [FirstSeenFrom::Mine, FirstSeenFrom::Peer] {
            let home = std::env::temp_dir().join(format!(
                "mdk-admission-existing-{}-{}",
                std::process::id(),
                source.as_text()
            ));
            let _ = crate::os::fs::remove_dir_all(&home);
            crate::os::fs::create_dir(&home).unwrap();
            let layout = StoreLayout::beside(&home, "table");
            let mut first = bundle(36, 0);
            first.header.proposer_slot = 0;
            first.header.memo = "our original words".into();
            let secp = Secp256k1::new();
            let key = SecretKey::from_slice(&[3; 32]).unwrap();
            let public = bitcoin::PublicKey::new(SecpPublicKey::from_secret_key(&secp, &key));
            let signature = bitcoin::ecdsa::Signature::sighash_all(
                secp.sign_ecdsa(&Message::from_digest([7; 32]), &key),
            );
            let mut baseline = Psbt::deserialize(&first.psbt).unwrap();
            baseline.inputs[0].partial_sigs.insert(public, signature);
            first.psbt = baseline.serialize();
            let incoming = bundle(37, 1);
            let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
            ledger
                .transaction(|tx| {
                    Ledger::sight(tx, &first.header, &first.psbt, source)?;
                    Ok(())
                })
                .unwrap();
            let ticket = ledger
                .prepare_admission(
                    incoming.context,
                    incoming.owner,
                    3,
                    &incoming.header,
                    &incoming.psbt,
                    &incoming.artifact,
                    &incoming.evidence,
                    &incoming.protocol,
                    false,
                )
                .unwrap();
            let receipts = ledger.admission_receipt_inputs(&[ticket]).unwrap();
            assert_eq!(receipts[0].bundle.prior.as_ref().unwrap().source, source);
            ledger
                .transaction(|tx| {
                    ledger.retain_artifact(tx, &incoming.artifact, 0)?;
                    apply_receipts(tx, &receipts)
                })
                .unwrap();
            ledger.finish_admissions(&[ticket]).unwrap();
            assert_eq!(
                ledger
                    .prepare_admission(
                        incoming.context,
                        incoming.owner,
                        3,
                        &incoming.header,
                        &incoming.psbt,
                        &incoming.artifact,
                        &incoming.evidence,
                        &incoming.protocol,
                        false
                    )
                    .unwrap(),
                ticket
            );
            ledger.checkpoint_journal_for_test().unwrap();
            drop(ledger);
            let db = crate::store::sqlite::open(&layout.database).unwrap();
            db.execute("DELETE FROM admission_receipts", []).unwrap();
            db.execute("DELETE FROM retained_artifacts", []).unwrap();
            db.execute("DELETE FROM motions", []).unwrap();
            drop(db);
            let restored = Ledger::open(&layout, &mut FixedEntropy).unwrap();
            let held = restored.motion(&first.header.txid).unwrap().unwrap();
            assert_eq!(held.header, first.header);
            assert_eq!(held.intake_member, 0);
            assert_eq!(held.first_seen_from, source);
            assert_eq!(
                held.psbt, first.psbt,
                "the local signature survives an arriving carrier that omits it"
            );
            assert!(!restored.has_signing_intent(&first.header.txid));
            drop(restored);
            crate::os::fs::remove_dir_all(home).unwrap();
        }
    }

    #[test]
    fn update_rollback_restores_verified_cells_without_changing_first_header() {
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        use bitcoin::secp256k1::{Message, PublicKey as SecpPublicKey};
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x29);
                Some(())
            }
        }
        let home = std::env::temp_dir().join(format!(
            "mdk-admission-update-rollback-{}",
            std::process::id()
        ));
        let _ = crate::os::fs::remove_dir_all(&home);
        crate::os::fs::create_dir(&home).unwrap();
        let layout = StoreLayout::beside(&home, "table");
        let first = bundle(26, 1);
        let mut update = bundle(27, 2);
        update.header.memo = "a later member's words".into();
        update.header.proposer_slot = 2;
        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[2; 32]).unwrap();
        let public = bitcoin::PublicKey::new(SecpPublicKey::from_secret_key(&secp, &key));
        let signature = bitcoin::ecdsa::Signature::sighash_all(
            secp.sign_ecdsa(&Message::from_digest([7; 32]), &key),
        );
        let mut update_psbt = Psbt::deserialize(&update.psbt).unwrap();
        update_psbt.inputs[0].partial_sigs.insert(public, signature);
        update.psbt = update_psbt.serialize();
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let first_id = ledger
            .prepare_admission(
                first.context,
                first.owner,
                3,
                &first.header,
                &first.psbt,
                &first.artifact,
                &first.evidence,
                &first.protocol,
                false,
            )
            .unwrap();
        let first_input = ledger.admission_receipt_inputs(&[first_id]).unwrap();
        ledger
            .transaction(|tx| {
                Ledger::sight(
                    tx,
                    &first.header,
                    &first.psbt,
                    crate::motion::header::FirstSeenFrom::Peer,
                )?;
                ledger.retain_artifact(tx, &first.artifact, 0)?;
                apply_receipts(tx, &first_input)
            })
            .unwrap();
        ledger.finish_admissions(&[first_id]).unwrap();
        let mut changed = update.clone();
        changed.artifact.logical_id = [28; 32];
        let evidence = &changed.evidence[0];
        let mut txout = evidence.txout().clone();
        txout.value = Amount::from_sat(txout.value.to_sat() + 1);
        changed.evidence[0] = InputEvidence::new(
            evidence.input_index(),
            evidence.outpoint(),
            txout,
            evidence.keychain(),
            evidence.derivation_index(),
        );
        let before = ledger.log_length().unwrap();
        assert_eq!(
            ledger.prepare_admission(
                changed.context,
                changed.owner,
                3,
                &changed.header,
                &changed.psbt,
                &changed.artifact,
                &changed.evidence,
                &changed.protocol,
                false
            ),
            Err(LedgerError::ContextMismatch)
        );
        assert_eq!(
            ledger.log_length().unwrap(),
            before,
            "changed static evidence is refused before Prepared can poison recovery"
        );
        let update_id = ledger
            .prepare_admission(
                update.context,
                update.owner,
                3,
                &update.header,
                &update.psbt,
                &update.artifact,
                &update.evidence,
                &update.protocol,
                false,
            )
            .unwrap();
        let update_input = ledger.admission_receipt_inputs(&[update_id]).unwrap();
        ledger
            .transaction(|tx| {
                let merged = merge_protected_cells(&first.psbt, &update.psbt)?;
                tx.execute(
                    "UPDATE motions SET psbt=?2 WHERE txid=?1",
                    rusqlite::params![first.header.txid.to_byte_array().as_slice(), merged],
                )
                .map_err(|_| LedgerError::Io)?;
                ledger.retain_artifact(tx, &update.artifact, 0)?;
                apply_receipts(tx, &update_input)
            })
            .unwrap();
        ledger.finish_admissions(&[update_id]).unwrap();
        drop(ledger);
        let db = crate::store::sqlite::open(&layout.database).unwrap();
        db.execute("DELETE FROM admission_receipts", []).unwrap();
        db.execute("DELETE FROM retained_artifacts", []).unwrap();
        db.execute("DELETE FROM motions", []).unwrap();
        drop(db);
        let mut recovered = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        recovered.reconcile_admissions().unwrap();
        let held = recovered.motion(&first.header.txid).unwrap().unwrap();
        assert_eq!(held.header, first.header);
        let psbt = Psbt::deserialize(&held.psbt).unwrap();
        assert_eq!(psbt.inputs[0].partial_sigs.get(&public), Some(&signature));
        let receipts: u64 = recovered
            .connection()
            .query_row("SELECT COUNT(*) FROM admission_receipts", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(receipts, 2);
        drop(recovered);
        crate::os::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn invalid_fixed_manifest_refuses_before_prepared_and_cold_open_stays_usable() {
        use crate::socket::seams::Entropy;
        use crate::table::seams::StoreLayout;
        struct FixedEntropy;
        impl Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(0x2a);
                Some(())
            }
        }
        let home = std::env::temp_dir().join(format!(
            "mdk-admission-unknown-parent-{}",
            std::process::id()
        ));
        let _ = crate::os::fs::remove_dir_all(&home);
        crate::os::fs::create_dir(&home).unwrap();
        let layout = StoreLayout::beside(&home, "table");
        let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        let mut source = bundle(28, 1);
        source.protocol = ProtocolPlan::Fixed {
            manifest: vec![1, 0],
        };
        let before = crate::os::fs::metadata(&layout.log).unwrap().len();
        assert_eq!(
            ledger.prepare_admission(
                source.context,
                source.owner,
                3,
                &source.header,
                &source.psbt,
                &source.artifact,
                &source.evidence,
                &source.protocol,
                false
            ),
            Err(LedgerError::ContextMismatch)
        );
        assert_eq!(crate::os::fs::metadata(&layout.log).unwrap().len(), before);
        assert!(ledger
            .with_journal_index(|index| Ok(index.admission.entries.is_empty()))
            .unwrap());
        assert!(!layout.signing.exists());
        drop(ledger);
        let reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
        assert!(reopened.ensure_usable().is_ok());
        drop(reopened);
        crate::os::fs::remove_dir_all(home).unwrap();
    }
}

#[cfg(all(test, any(test, feature = "test-support")))]
#[path = "admission_crash_tests.rs"]
mod crash_tests;
