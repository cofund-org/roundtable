//! Wallet-neutral classifying differ for BIP-174 extension fields.
//!
//! This module is a deliberate outlier in this crate: it takes no policy, no
//! wallet, no MDK identity, and no coordination type. It is a free-standing
//! function over two [`Psbt`] values, so any wallet can run it against its own
//! implementation without adopting anything else from MDK.
//!
//! It imports `bitcoin::` directly rather than the `bdk_wallet::bitcoin::`
//! re-export, and touches no `bdk_wallet` item, so it moves to a BDK-free
//! primitives crate unchanged. See `docs/PRIMITIVES_LIBRARY_DESIGN.md`.
//!
//! # Why a differ and not a verdict
//!
//! MDK's strict native-P2WSH admission deliberately *rejects* a PSBT whose
//! extension maps differ from an authorized baseline. That strictness is
//! appropriate at an exact-baseline boundary, but it is **stricter than
//! BIP-174**, whose Combiner rule is a union: a conformant peer may legitimately
//! *add* pairs.
//!
//! So the exported primitive reports *what changed* and leaves the accept or
//! reject decision to the caller. Dropping a field the implementation does not
//! understand violates the Signer-role MUST; adding one does not. Only the
//! caller knows which role it is performing, so only the caller can set policy.
//!
//! # Scope, and why it is deliberately extension-maps-only
//!
//! Compares the `unknown` and `proprietary` maps of the global, per-input and
//! per-output key-value maps. It says nothing about signatures, scripts,
//! amounts, or transaction structure — those are covered by review and
//! admission, not here.
//!
//! It deliberately does **not** report deltas in typed non-final fields such as
//! `bip32_derivation`, `sighash_type`, `redeem_script` or `witness_script`,
//! because a conformant Input Finalizer is *supposed* to clear those. BIP-174
//! says "All other data except the UTXO and unknown fields (including
//! `PSBT_IN_PROPRIETARY` fields the Input Finalizer does not understand) in the
//! input key-value map should be cleared from the PSBT." Only the excepted set —
//! the UTXO, unknown, and not-understood proprietary fields — is expected to
//! survive finalization.
//!
//! So a differ that flagged a cleared `bip32_derivation` would report
//! spec-conformant behaviour as a defect. MDK's own admission path depends on
//! this distinction: it tolerates the finalizer clearing `bip32_derivation`
//! (`policy.rs` accepts an empty map and rejects only a *changed* nonempty one)
//! while requiring the extension maps to match the baseline exactly.
//!
//! Consequence for how upstream defects are described: rust-miniscript's
//! finalizer restoring only four fields destroys `unknown`/`proprietary`, which
//! contravenes the carve-out. That it also drops `bip32_derivation` and
//! `sighash_type` is not itself a defect. State the narrow claim.

use core::fmt;

use bitcoin::psbt::{raw, Psbt};

/// One extension key-value pair that differs between two PSBTs.
///
/// `key` and `proprietary_key` carry the raw key so a caller can report exactly
/// which record moved without needing to understand its meaning.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PsbtFieldDelta {
    /// A global `unknown` record.
    GlobalUnknown {
        /// Raw key of the affected global record.
        key: raw::Key,
    },
    /// A global `PSBT_GLOBAL_PROPRIETARY` record.
    GlobalProprietary {
        /// Raw proprietary key of the affected global record.
        key: raw::ProprietaryKey,
    },
    /// A per-input `unknown` record.
    InputUnknown {
        /// Zero-based input index.
        index: usize,
        /// Raw key of the affected input record.
        key: raw::Key,
    },
    /// A per-input `PSBT_IN_PROPRIETARY` record.
    InputProprietary {
        /// Zero-based input index.
        index: usize,
        /// Raw proprietary key of the affected input record.
        key: raw::ProprietaryKey,
    },
    /// A per-output `unknown` record.
    OutputUnknown {
        /// Zero-based output index.
        index: usize,
        /// Raw key of the affected output record.
        key: raw::Key,
    },
    /// A per-output `PSBT_OUT_PROPRIETARY` record.
    OutputProprietary {
        /// Zero-based output index.
        index: usize,
        /// Raw proprietary key of the affected output record.
        key: raw::ProprietaryKey,
    },
}

/// How an extension record changed between baseline and candidate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PsbtFieldChange {
    /// Present in the baseline and absent from the candidate.
    ///
    /// For a Signer or Combiner this is the BIP-174 violation: the Signer-role
    /// rule requires pairs it does not understand to be passed through on
    /// re-serialization, and the Combiner's output must contain all pairs from
    /// its inputs. The Input Finalizer's clearing rule explicitly excepts
    /// unknown and not-understood proprietary fields, so finalization is not a
    /// licence to drop them either.
    Dropped,
    /// Present in both, with a different value.
    Modified,
    /// Absent from the baseline and present in the candidate.
    ///
    /// Permitted by BIP-174's union semantics. Reported so a caller running a
    /// stricter authorized-baseline-plus-delta policy can still act on it.
    Added,
}

/// A single classified difference.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PsbtFieldLoss {
    /// How the record changed between baseline and candidate.
    pub change: PsbtFieldChange,
    /// Which extension record changed, and where.
    pub field: PsbtFieldDelta,
}

impl PsbtFieldLoss {
    /// Whether this difference is a BIP-174 pass-through violation for a Signer,
    /// Combiner, or Input Finalizer, as opposed to a permitted addition.
    pub fn violates_pass_through(&self) -> bool {
        matches!(
            self.change,
            PsbtFieldChange::Dropped | PsbtFieldChange::Modified
        )
    }
}

impl fmt::Display for PsbtFieldLoss {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let change = match self.change {
            PsbtFieldChange::Dropped => "dropped",
            PsbtFieldChange::Modified => "modified",
            PsbtFieldChange::Added => "added",
        };
        match &self.field {
            PsbtFieldDelta::GlobalUnknown { key } => {
                write!(formatter, "global unknown type {} {change}", key.type_value)
            }
            PsbtFieldDelta::GlobalProprietary { key } => {
                write!(
                    formatter,
                    "global proprietary subtype {} {change}",
                    key.subtype
                )
            }
            PsbtFieldDelta::InputUnknown { index, key } => write!(
                formatter,
                "input {index} unknown type {} {change}",
                key.type_value
            ),
            PsbtFieldDelta::InputProprietary { index, key } => write!(
                formatter,
                "input {index} proprietary subtype {} {change}",
                key.subtype
            ),
            PsbtFieldDelta::OutputUnknown { index, key } => write!(
                formatter,
                "output {index} unknown type {} {change}",
                key.type_value
            ),
            PsbtFieldDelta::OutputProprietary { index, key } => write!(
                formatter,
                "output {index} proprietary subtype {} {change}",
                key.subtype
            ),
        }
    }
}

/// Compare the BIP-174 extension maps of two PSBTs.
///
/// An empty result means every `unknown` and `proprietary` record in `baseline`
/// survived into `candidate` byte-identically, and `candidate` added none.
///
/// Differing input or output counts are reported as dropped or added records for
/// the positions that exist on only one side, rather than being treated as an
/// error: the point of this primitive is to describe, not to adjudicate.
///
/// # Example
///
/// ```
/// # use roundtable_core::spend_verification::script::wsh::psbt_diff::psbt_field_loss;
/// # fn check(before: &bitcoin::psbt::Psbt, after: &bitcoin::psbt::Psbt) -> bool {
/// // A wallet can assert its own round-trip preserves extension fields.
/// psbt_field_loss(before, after)
///     .iter()
///     .all(|delta| !delta.violates_pass_through())
/// # }
/// ```
pub fn psbt_field_loss(baseline: &Psbt, candidate: &Psbt) -> Vec<PsbtFieldLoss> {
    let mut deltas = Vec::new();

    compare_maps(
        &baseline.unknown,
        &candidate.unknown,
        &mut deltas,
        |key, change| PsbtFieldLoss {
            change,
            field: PsbtFieldDelta::GlobalUnknown { key },
        },
    );
    compare_maps(
        &baseline.proprietary,
        &candidate.proprietary,
        &mut deltas,
        |key, change| PsbtFieldLoss {
            change,
            field: PsbtFieldDelta::GlobalProprietary { key },
        },
    );

    let input_count = baseline.inputs.len().max(candidate.inputs.len());
    for index in 0..input_count {
        let base_input = baseline.inputs.get(index);
        let cand_input = candidate.inputs.get(index);
        compare_maps(
            base_input
                .map(|input| &input.unknown)
                .unwrap_or(&EMPTY_UNKNOWN),
            cand_input
                .map(|input| &input.unknown)
                .unwrap_or(&EMPTY_UNKNOWN),
            &mut deltas,
            |key, change| PsbtFieldLoss {
                change,
                field: PsbtFieldDelta::InputUnknown { index, key },
            },
        );
        compare_maps(
            base_input
                .map(|input| &input.proprietary)
                .unwrap_or(&EMPTY_PROPRIETARY),
            cand_input
                .map(|input| &input.proprietary)
                .unwrap_or(&EMPTY_PROPRIETARY),
            &mut deltas,
            |key, change| PsbtFieldLoss {
                change,
                field: PsbtFieldDelta::InputProprietary { index, key },
            },
        );
    }

    let output_count = baseline.outputs.len().max(candidate.outputs.len());
    for index in 0..output_count {
        let base_output = baseline.outputs.get(index);
        let cand_output = candidate.outputs.get(index);
        compare_maps(
            base_output
                .map(|output| &output.unknown)
                .unwrap_or(&EMPTY_UNKNOWN),
            cand_output
                .map(|output| &output.unknown)
                .unwrap_or(&EMPTY_UNKNOWN),
            &mut deltas,
            |key, change| PsbtFieldLoss {
                change,
                field: PsbtFieldDelta::OutputUnknown { index, key },
            },
        );
        compare_maps(
            base_output
                .map(|output| &output.proprietary)
                .unwrap_or(&EMPTY_PROPRIETARY),
            cand_output
                .map(|output| &output.proprietary)
                .unwrap_or(&EMPTY_PROPRIETARY),
            &mut deltas,
            |key, change| PsbtFieldLoss {
                change,
                field: PsbtFieldDelta::OutputProprietary { index, key },
            },
        );
    }

    deltas
}

/// Convenience wrapper: true when no record was dropped or modified.
///
/// Additions are permitted by BIP-174's union rule and do not fail this check.
/// A caller enforcing an authorized-baseline-plus-delta policy should inspect
/// [`psbt_field_loss`] directly instead.
pub fn preserves_extension_fields(baseline: &Psbt, candidate: &Psbt) -> bool {
    psbt_field_loss(baseline, candidate)
        .iter()
        .all(|delta| !delta.violates_pass_through())
}

type UnknownMap = std::collections::BTreeMap<raw::Key, Vec<u8>>;
type ProprietaryMap = std::collections::BTreeMap<raw::ProprietaryKey, Vec<u8>>;

static EMPTY_UNKNOWN: UnknownMap = UnknownMap::new();
static EMPTY_PROPRIETARY: ProprietaryMap = ProprietaryMap::new();

fn compare_maps<K, F>(
    baseline: &std::collections::BTreeMap<K, Vec<u8>>,
    candidate: &std::collections::BTreeMap<K, Vec<u8>>,
    deltas: &mut Vec<PsbtFieldLoss>,
    describe: F,
) where
    K: Ord + Clone,
    F: Fn(K, PsbtFieldChange) -> PsbtFieldLoss,
{
    for (key, base_value) in baseline {
        match candidate.get(key) {
            None => deltas.push(describe(key.clone(), PsbtFieldChange::Dropped)),
            Some(candidate_value) if candidate_value != base_value => {
                deltas.push(describe(key.clone(), PsbtFieldChange::Modified));
            }
            Some(_) => {}
        }
    }
    for key in candidate.keys() {
        if !baseline.contains_key(key) {
            deltas.push(describe(key.clone(), PsbtFieldChange::Added));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;
    use bitcoin::{OutPoint, Sequence, Transaction, TxIn, TxOut, Witness};

    fn unsigned_psbt(inputs: usize, outputs: usize) -> Psbt {
        let transaction = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: (0..inputs)
                .map(|_| TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: Default::default(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: (0..outputs)
                .map(|_| TxOut {
                    value: bitcoin::Amount::from_sat(1_000),
                    script_pubkey: Default::default(),
                })
                .collect(),
        };
        Psbt::from_unsigned_tx(transaction).expect("unsigned transaction is a valid PSBT base")
    }

    fn unknown_key(type_value: u8) -> raw::Key {
        raw::Key {
            type_value,
            key: vec![0xaa],
        }
    }

    fn proprietary_key(subtype: u8) -> raw::ProprietaryKey {
        raw::ProprietaryKey {
            prefix: b"MDK".to_vec(),
            subtype,
            key: vec![0x01],
        }
    }

    #[test]
    fn identical_psbts_report_no_delta() {
        let baseline = unsigned_psbt(1, 1);
        assert!(psbt_field_loss(&baseline, &baseline.clone()).is_empty());
        assert!(preserves_extension_fields(&baseline, &baseline.clone()));
    }

    #[test]
    fn dropped_input_unknown_is_a_pass_through_violation() {
        let mut baseline = unsigned_psbt(1, 1);
        baseline.inputs[0]
            .unknown
            .insert(unknown_key(0x14), vec![0x01, 0x02]);
        let candidate = unsigned_psbt(1, 1);

        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].change, PsbtFieldChange::Dropped);
        assert!(deltas[0].violates_pass_through());
        assert!(!preserves_extension_fields(&baseline, &candidate));
    }

    #[test]
    fn cleared_input_proprietary_is_a_pass_through_violation() {
        let mut baseline = unsigned_psbt(1, 1);
        baseline.inputs[0]
            .proprietary
            .insert(proprietary_key(1), vec![0xff]);
        let candidate = unsigned_psbt(1, 1);

        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 1);
        assert!(matches!(
            deltas[0].field,
            PsbtFieldDelta::InputProprietary { index: 0, .. }
        ));
        assert!(deltas[0].violates_pass_through());
    }

    /// The behaviour that distinguishes this differ from an unconditional
    /// reject: BIP-174's Combiner rule is a union, so a peer that ADDS a record
    /// is conformant. It is reported, but it is not a violation.
    #[test]
    fn added_record_is_reported_but_not_a_violation() {
        let baseline = unsigned_psbt(1, 1);
        let mut candidate = unsigned_psbt(1, 1);
        candidate.inputs[0]
            .unknown
            .insert(unknown_key(0x15), vec![0x09]);

        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].change, PsbtFieldChange::Added);
        assert!(!deltas[0].violates_pass_through());
        assert!(preserves_extension_fields(&baseline, &candidate));
    }

    #[test]
    fn modified_value_is_a_violation() {
        let mut baseline = unsigned_psbt(1, 1);
        baseline.inputs[0]
            .unknown
            .insert(unknown_key(0x16), vec![1]);
        let mut candidate = unsigned_psbt(1, 1);
        candidate.inputs[0]
            .unknown
            .insert(unknown_key(0x16), vec![2]);

        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].change, PsbtFieldChange::Modified);
        assert!(deltas[0].violates_pass_through());
    }

    #[test]
    fn global_and_output_levels_are_covered() {
        let mut baseline = unsigned_psbt(1, 2);
        baseline.unknown.insert(unknown_key(0x70), vec![0x01]);
        baseline.proprietary.insert(proprietary_key(2), vec![0x02]);
        baseline.outputs[1]
            .unknown
            .insert(unknown_key(0x06), vec![0x03]);
        baseline.outputs[1]
            .proprietary
            .insert(proprietary_key(3), vec![0x04]);

        let candidate = unsigned_psbt(1, 2);
        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 4);
        assert!(deltas.iter().all(|d| d.change == PsbtFieldChange::Dropped));
        assert!(deltas
            .iter()
            .any(|d| matches!(d.field, PsbtFieldDelta::GlobalUnknown { .. })));
        assert!(deltas
            .iter()
            .any(|d| matches!(d.field, PsbtFieldDelta::GlobalProprietary { .. })));
        assert!(deltas
            .iter()
            .any(|d| matches!(d.field, PsbtFieldDelta::OutputUnknown { index: 1, .. })));
        assert!(deltas
            .iter()
            .any(|d| matches!(d.field, PsbtFieldDelta::OutputProprietary { index: 1, .. })));
    }

    /// A truncated candidate must be described, not panic: differing counts are
    /// reported as drops for the positions that exist only on the baseline side.
    #[test]
    fn mismatched_input_counts_do_not_panic() {
        let mut baseline = unsigned_psbt(2, 1);
        baseline.inputs[1]
            .unknown
            .insert(unknown_key(0x18), vec![0x07]);
        let candidate = unsigned_psbt(1, 1);

        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas.len(), 1);
        assert!(matches!(
            deltas[0].field,
            PsbtFieldDelta::InputUnknown { index: 1, .. }
        ));
        assert_eq!(deltas[0].change, PsbtFieldChange::Dropped);
    }

    /// Locks the policy split that MDK's terminal admission depends on: the
    /// differ reports an addition without calling it a pass-through violation,
    /// and the strict caller rejects it anyway. If this ever collapses into one
    /// verdict, admission silently changes meaning.
    #[test]
    fn strict_caller_and_pass_through_verdict_are_independent() {
        let baseline = unsigned_psbt(1, 1);
        let mut candidate = unsigned_psbt(1, 1);
        candidate.inputs[0]
            .proprietary
            .insert(proprietary_key(9), vec![0xab]);

        let deltas = psbt_field_loss(&baseline, &candidate);
        // A strict caller (MDK admission) sees a non-empty delta and rejects.
        assert!(!deltas.is_empty());
        // A BIP-174 Combiner-conformant caller sees no violation and accepts.
        assert!(deltas.iter().all(|d| !d.violates_pass_through()));
        assert!(preserves_extension_fields(&baseline, &candidate));
    }

    /// A conformant Input Finalizer clears typed non-final fields; the differ
    /// must stay silent about that or it would report spec-conformant behaviour
    /// as a defect and break MDK's own admission.
    #[test]
    fn cleared_typed_non_final_fields_are_not_reported() {
        let mut baseline = unsigned_psbt(1, 1);
        baseline.inputs[0].sighash_type = Some(bitcoin::psbt::PsbtSighashType::from(
            bitcoin::sighash::EcdsaSighashType::All,
        ));
        // Candidate has the typed field cleared, as a finalizer would leave it.
        let candidate = unsigned_psbt(1, 1);

        assert!(psbt_field_loss(&baseline, &candidate).is_empty());
        assert!(preserves_extension_fields(&baseline, &candidate));
    }

    #[test]
    fn display_is_human_readable() {
        let mut baseline = unsigned_psbt(1, 1);
        baseline.inputs[0]
            .unknown
            .insert(unknown_key(0x14), vec![0x01]);
        let candidate = unsigned_psbt(1, 1);
        let deltas = psbt_field_loss(&baseline, &candidate);
        assert_eq!(deltas[0].to_string(), "input 0 unknown type 20 dropped");
    }
}
