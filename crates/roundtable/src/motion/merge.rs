//! Taking in somebody else's signatures.
//!
//! # Which primitive, and why it matters
//!
//! The obvious call is the one that combines PSBTs, and it is the wrong one:
//! it requires quorum, so it fails on every arrival during the whole period a
//! table is *waiting for signatures* — which is where a 2-of-3 spends most of
//! its life. Reaching for it and then working around the failure under time
//! pressure is a good way to end up trusting a peer's bytes.
//!
//! The right one is the foreign-delta admission, which verifies each signature
//! cell against *this wallet's own* view of the script and amount, adopts only
//! `partial_sigs`, and drops the cells that do not verify with a count. It has
//! no opinion about quorum, which is the point: a merge is not a completion.
//!
//! # What a device holds
//!
//! A delta is admitted *against a baseline*, and a baseline is the unsigned
//! transaction by definition — admitting a signed one would make the thing
//! being proved depend on the proofs. So merging one arrival into the baseline
//! yields that arrival and nothing else, and a device that did only that would
//! drop its own signature the moment a peer's arrived. Two seats signing
//! without having seen each other would each end up holding the other's
//! signature and neither could reach the threshold.
//!
//! What a device holds is therefore a [`HeldMotion`]: the baseline, and the
//! accumulation of every cell proved against it. Each arrival is merged with
//! what is already held rather than replacing it, and what is already held goes
//! first, so a peer cannot displace a signature this device proved and
//! recorded.
//!
//! Only the accumulation is stored. The baseline is recovered from it by
//! stripping the signatures, which is exact — so there is one artifact on disk
//! and no way for a device to come back holding a baseline and an accumulation
//! that belong to different transactions.
//!
//! # Nothing a peer sends is trusted
//!
//! A proposal's inputs are resolved through this wallet's own view before
//! anything is admitted, never from the evidence the proposal carries. A peer
//! that could supply its own input evidence could describe a coin that does not
//! exist, or one worth far more than it is, and have this device sign over the
//! description rather than the coin.
//!
//! # The header is adopted once
//!
//! A memo and a proposer slot come from the first arrival for a transaction and
//! are never taken from a later one. Otherwise any member could rewrite what
//! everyone else sees a spend as being *for*, at any point before it confirms,
//! by forwarding the same transaction with different words attached.

use bitcoin::Txid;
use roundtable_core::spend_verification::script::wsh::{AdmittedPartialPsbt, AdmittedPsbt, PsbtError, RangedP2wsh};
use roundtable_core::spend_verification::script::InputEvidence;

use crate::table::seams::WalletView;

/// What a merge did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Merge {
    /// A transaction this device had not seen.
    ///
    /// Held for review rather than acted on: the first time a spend appears,
    /// somebody has to look at it.
    NewProposal {
        /// The normalized baseline this device will hold.
        psbt: Vec<u8>,
        /// Signature cells the proposal already carried.
        cells: usize,
    },
    /// A transaction this device already had.
    Merged {
        /// The combined result.
        psbt: Vec<u8>,
        /// Signature cells now held.
        cells: usize,
        /// Cells that did not verify and were dropped.
        ///
        /// Worth surfacing rather than swallowing: a roster member sending
        /// something that does not verify against this wallet's own view is
        /// either broken or hostile, and both are worth knowing.
        discarded: usize,
        /// Whether anything new was actually adopted.
        ///
        /// A re-delivery of what this device already holds is normal — every
        /// relay serves the same history — and must not look like progress.
        changed: bool,
    },
}

/// Why an arrival was refused.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MergeRefusal {
    /// The transaction spends a coin this wallet cannot account for.
    ///
    /// Never resolved from the proposal's own evidence: a peer that could
    /// supply that could describe a coin worth more than it is and have this
    /// device sign over the description.
    UnknownInput,
    /// The transaction is not one this table could have made.
    NotOurs(PsbtError),
    /// What this device holds is not a transaction this table could have made.
    ///
    /// Distinct from [`Self::NotOurs`], which is about an arrival: this is the
    /// device's own stored artifact, so it means local damage rather than a
    /// peer misbehaving. Structural only — a damaged *signature* is dropped and
    /// counted by [`hold`] rather than refused, because a refusal with nothing
    /// behind it would leave the motion unopenable.
    HeldUnusable(PsbtError),
    /// The arrival claims to be a transaction it is not.
    ///
    /// The identifier is the motion's identity, so an arrival whose bytes
    /// produce a different one is either corrupt or an attempt to have this
    /// device merge one transaction's signatures into another.
    IdentityMismatch,
}

#[cfg(test)]
/// Take in an arrival for a transaction this device has not seen.
///
/// # Errors
///
/// [`MergeRefusal::UnknownInput`] if any coin is unaccounted for, and
/// [`MergeRefusal::NotOurs`] if the transaction is not one this table's policy
/// could have produced.
pub fn admit_proposal(
    profile: &RangedP2wsh,
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
) -> Result<(Merge, AdmittedPsbt), MergeRefusal> {
    let evidence = resolve_locally(wallet, psbt_bytes, claimed_txid)?;
    let parsed =
        bitcoin::psbt::Psbt::deserialize(psbt_bytes).map_err(|_| MergeRefusal::IdentityMismatch)?;
    let outputs = parsed
        .unsigned_tx
        .output
        .iter()
        .map(|out| wallet.output_derivation(&out.script_pubkey))
        .collect::<Vec<_>>();
    let admitted = profile
        .reconstruct_psbt_bytes(psbt_bytes, &evidence, &outputs)
        .map_err(MergeRefusal::NotOurs)?;
    // A total, not a minimum: the field says how many cells the proposal
    // carried. Always zero today, because an admitted baseline is unsigned by
    // definition -- computed rather than written as a literal so it stops being
    // zero if that ever stops being true.
    let cells = admitted
        .psbt()
        .inputs
        .iter()
        .map(|input| input.partial_sigs.len())
        .sum();
    Ok((
        Merge::NewProposal {
            psbt: admitted.psbt_bytes().to_vec(),
            cells,
        },
        admitted,
    ))
}

/// Resolve every input through this wallet, after checking identity.
///
/// The identity check comes first, before anything expensive: an arrival that
/// is not the transaction it says it is has no business reaching the resolver.
/// Resolution is local, always — the line between signing a coin and signing a
/// peer's description of a coin.
fn resolve_locally(
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
) -> Result<Vec<InputEvidence>, MergeRefusal> {
    let parsed =
        bitcoin::psbt::Psbt::deserialize(psbt_bytes).map_err(|_| MergeRefusal::IdentityMismatch)?;
    if parsed.unsigned_tx.compute_txid() != *claimed_txid {
        return Err(MergeRefusal::IdentityMismatch);
    }

    let mut evidence: Vec<InputEvidence> = Vec::with_capacity(parsed.unsigned_tx.input.len());
    let mut missing = false;
    for (index, input) in parsed.unsigned_tx.input.iter().enumerate() {
        let Some(resolved) = wallet.resolve(&input.previous_output) else {
            // Resolve the whole bounded input set so the runtime can acquire
            // missing parents together, without one relay replay per input.
            missing = true;
            continue;
        };
        evidence.push(InputEvidence::new(
            u32::try_from(index).map_err(|_| MergeRefusal::UnknownInput)?,
            resolved.outpoint,
            resolved.txout,
            resolved.keychain,
            resolved.derivation_index,
        ));
    }
    if missing {
        Err(MergeRefusal::UnknownInput)
    } else {
        Ok(evidence)
    }
}

/// One motion as a device holds it: a baseline, and everything proved against it.
///
/// The two are private and always built together, so a baseline can never be
/// paired with an accumulation belonging to a different transaction.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeldMotion {
    baseline: AdmittedPsbt,
    accumulated: AdmittedPartialPsbt,
}

impl HeldMotion {
    /// The bytes to store, and the bytes to forward.
    #[must_use]
    pub fn psbt_bytes(&self) -> &[u8] {
        self.accumulated.psbt_bytes()
    }

    /// The unsigned transaction every cell was proved against.
    #[must_use]
    pub fn baseline(&self) -> &AdmittedPsbt {
        &self.baseline
    }

    /// Signature cells across every input.
    ///
    /// The total, for reporting how much of a transaction is signed. What
    /// decides whether it is *complete* is the minimum across inputs, which
    /// lives in the phase function — a transaction is only as finished as its
    /// weakest input.
    #[must_use]
    pub fn cells(&self) -> usize {
        self.accumulated.signature_cells().len()
    }

    /// Signatures on the least-signed input, for the phase function.
    #[must_use]
    pub fn signatures(&self) -> usize {
        weakest_input(self.accumulated.psbt())
    }
}

/// Pick up a motion from the bytes a device stored, and say what did not survive.
///
/// The baseline is recovered by stripping the signatures rather than stored
/// alongside them, so there is one artifact and no way for the two to disagree.
///
/// Every cell is re-proved against this device's own derivation, and any that
/// does not is dropped and counted rather than refused. Refusing would be the
/// worse failure: bytes that cannot be picked up cannot be merged into either,
/// so a single damaged signature would wedge the motion with no way back in.
/// Dropping loses at most signatures, and losing this device's own is
/// recoverable — the latch re-admits the transaction it is already held for, so
/// the device can sign it again.
///
/// A non-zero count is worth telling somebody about. It means stored bytes
/// stopped proving out, which is not something a working device does.
///
/// # Errors
///
/// [`MergeRefusal::UnknownInput`] if any coin is unaccounted for,
/// [`MergeRefusal::IdentityMismatch`] if the bytes are not that transaction,
/// and [`MergeRefusal::HeldUnusable`] if what is left after stripping the
/// signatures is not a transaction this table could have made.
pub fn hold(
    profile: &RangedP2wsh,
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
) -> Result<(HeldMotion, usize), MergeRefusal> {
    let evidence = resolve_locally(wallet, psbt_bytes, claimed_txid)?;
    let parsed =
        bitcoin::psbt::Psbt::deserialize(psbt_bytes).map_err(|_| MergeRefusal::IdentityMismatch)?;
    let outputs = parsed
        .unsigned_tx
        .output
        .iter()
        .map(|out| wallet.output_derivation(&out.script_pubkey))
        .collect::<Vec<_>>();
    let baseline = profile
        .reconstruct_psbt_bytes(psbt_bytes, &evidence, &outputs)
        .map_err(MergeRefusal::HeldUnusable)?;

    // The tolerant admission, which is also the one that accepts an artifact
    // carrying no cells at all — what a device holds before anyone has signed.
    let delta = profile
        .admit_foreign_signature_delta(&baseline, psbt_bytes)
        .map_err(MergeRefusal::HeldUnusable)?;
    let dropped = delta.discarded_cells();

    Ok((
        HeldMotion {
            baseline,
            accumulated: delta.into_delta(),
        },
        dropped,
    ))
}

/// Take in an arrival for a transaction this device already holds.
///
/// Returns what the merge did, and what the device now holds. The new holding
/// is what must be stored: dropping it and keeping only the report would lose
/// every signature again on the next arrival.
///
/// # Errors
///
/// [`MergeRefusal::NotOurs`] if the arrival is not a signature-only delta over
/// this baseline.
pub fn merge_signatures(
    profile: &RangedP2wsh,
    held: &HeldMotion,
    arrival_bytes: &[u8],
) -> Result<(Merge, HeldMotion), MergeRefusal> {
    let incoming = profile
        .reconstruct_psbt_bytes(
            arrival_bytes,
            held.baseline.input_evidence(),
            &vec![None; held.baseline.psbt().outputs.len()],
        )
        .map_err(MergeRefusal::NotOurs)?;
    if incoming.psbt().unsigned_tx != held.baseline.psbt().unsigned_tx {
        return Err(MergeRefusal::IdentityMismatch);
    }
    let mut combined = held.baseline.psbt().clone();
    for (kept, other) in combined.outputs.iter_mut().zip(&incoming.psbt().outputs) {
        if kept.bip32_derivation.is_empty() {
            kept.clone_from(other);
        }
    }
    let baseline = profile
        .admit_psbt(&combined, held.baseline.input_evidence())
        .map_err(MergeRefusal::NotOurs)?;
    let stored = profile
        .admit_foreign_signature_delta(&baseline, held.psbt_bytes())
        .map_err(MergeRefusal::HeldUnusable)?;
    // No quorum requirement, by design. This runs on every arrival during the
    // entire period a table is waiting for signatures.
    let arrival = profile
        .admit_foreign_signature_delta(&baseline, arrival_bytes)
        .map_err(MergeRefusal::NotOurs)?;
    let discarded = arrival.discarded_cells();

    // What this device already holds goes first, so an arriving signature can
    // never displace one this device proved and recorded.
    let accumulated = profile
        .merge_partial_psbts(&baseline, &[stored.into_delta(), arrival.into_delta()])
        .map_err(MergeRefusal::NotOurs)?;

    let before = held.cells();
    let next = HeldMotion {
        baseline,
        accumulated,
    };
    let after = next.cells();

    Ok((
        Merge::Merged {
            psbt: next.psbt_bytes().to_vec(),
            cells: after,
            discarded,
            // A re-delivery of what this device already holds is the normal
            // case, not progress: every relay serves the same history and
            // overlapping backfill windows deliver it more than once.
            changed: after > before || next.baseline.psbt_bytes() != held.baseline.psbt_bytes(),
        },
        next,
    ))
}

/// Signatures on the least-signed input.
///
/// The number the phase function compares against the threshold.
#[must_use]
pub fn weakest_input(psbt: &bitcoin::psbt::Psbt) -> usize {
    psbt.inputs
        .iter()
        .map(|input| input.partial_sigs.len())
        .min()
        .unwrap_or(0)
}
