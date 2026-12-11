use crate::spend_verification::script::{negotiated::{DerivedPolicy, ThresholdPolicy}, Cosigner};
use super::types::Cbor;
use super::*;
use bitcoin::hashes::Hash;
use bitcoin::{
    absolute, transaction, Amount, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use std::collections::{BTreeMap, BTreeSet};

/// The complete result of selection over the authenticated frozen offers supplied.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Selection {
    /// Some expected authenticated offers have not arrived.
    Pending {
        /// Missing seat numbers in ascending order.
        missing: Vec<u8>,
    },
    /// A conclusive incompatibility permits an undecided seat to refuse.
    Incompatible(RejectReason),
    /// The requested wallet fits every seat’s reported capabilities.
    Selected(Selected),
}
/// A validated exact configuration and its real public Bitcoin projection.
#[derive(Clone, Debug)]
pub struct Selected {
    /// Final configuration requiring every seat's approval.
    pub configuration: Configuration,
    /// Every original offer ID in seat order.
    pub offers: Vec<Id>,
    /// Exact script/descriptor projection owned by the Bitcoin mechanism.
    pub policy: ThresholdPolicy,
    /// Serialized fully contributed sizing fixture at all-seat required minima; 0 for a P2MR
    /// table, which has none.
    pub minimum_psbt_bytes: usize,
}

/// Project exact public policy bytes. This grants neither local consent nor signing authority.
pub fn project_policy(
    intent: &IntentCore,
    choice: Choice,
    keys: &[KeyBinding],
) -> Result<ThresholdPolicy, Error> {
    let network = match intent.chain.network {
        0 => bitcoin::Network::Bitcoin,
        1 => bitcoin::Network::Testnet,
        2 => bitcoin::Network::Signet,
        3 => bitcoin::Network::Regtest,
        4 => bitcoin::Network::Testnet4,
        _ => return Err(Error::Malformed),
    };
    for key in keys {
        KeyBinding::parse(&key.value())?;
        key.check_network(intent.chain.network)?;
    }
    if keys.len() != intent.members as usize {
        return Err(Error::Unsupported);
    }
    if choice.p2mr() {
        return p2mr_policy(intent, keys);
    }
    let keys = keys
        .iter()
        .map(|key| match key {
            KeyBinding::Hd {
                xpub,
                fingerprint,
                origin,
            } => Ok(Cosigner::new(*fingerprint, origin.clone(), *xpub)),
            KeyBinding::Frost { .. } | KeyBinding::P2mr { .. } => Err(Error::Unsupported),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if choice.musig2() {
        if intent.threshold as usize != keys.len() {
            return Err(Error::Unsupported);
        }
        return ThresholdPolicy::musig2(network, keys).map_err(|_| Error::Unsupported);
    }
    match choice {
        Choice::P2wshHd => {
            ThresholdPolicy::p2wsh(network, intent.threshold, keys).map_err(|_| Error::Unsupported)
        }
        _ => Err(Error::Unsupported),
    }
}

/// A Post-quantum table's keys, validated together (`docs/p2mr-multisig-spec.md` §1.4): every
/// seat a P2MR binding at this build's rules version, distinct device ids, each key in its role
/// and no key repeated anywhere, at one of the type's quorums on one of its chains.
#[cfg(feature = "experimental-p2mr")]
fn p2mr_policy(intent: &IntentCore, keys: &[KeyBinding]) -> Result<ThresholdPolicy, Error> {
    use roundtable_p2mr::{keys::check_member_keys, P2mrKey};
    if !matches!((intent.threshold, intent.members), (2, 2) | (2, 3) | (3, 5))
        || !matches!(
            crate::Network::from_negotiation_chain(&intent.chain),
            Some(crate::Network::Shrincsnet | crate::Network::Regtest)
        )
    {
        return Err(Error::Unsupported);
    }
    let mut devices = BTreeSet::new();
    let mut pairs = Vec::with_capacity(keys.len());
    for key in keys {
        let KeyBinding::P2mr {
            rules_version,
            device,
            static_key,
            identity_key,
        } = key
        else {
            return Err(Error::Unsupported);
        };
        if *rules_version != P2MR_RULES_VERSION || !devices.insert(*device) {
            return Err(Error::Unsupported);
        }
        let parse = |k: &[u8; 49]| P2mrKey::from_slice(k).map_err(|_| Error::Unsupported);
        pairs.push((parse(static_key)?, parse(identity_key)?));
    }
    check_member_keys(&pairs).map_err(|_| Error::Unsupported)?;
    Ok(ThresholdPolicy::P2mr {
        threshold: intent.threshold,
    })
}
#[cfg(not(feature = "experimental-p2mr"))]
fn p2mr_policy(_: &IntentCore, _: &[KeyBinding]) -> Result<ThresholdPolicy, Error> {
    Err(Error::Unsupported)
}

/// Select deterministically; unauthenticated/malformed input is an error, never a veto.
pub fn select(intent: &Wire, claims: &[Wire], offers: &[Wire]) -> Result<Selection, Error> {
    let ic = intent.intent()?;
    intent.verify(intent, &[])?;
    let mut seats = BTreeMap::new();
    for wire in offers {
        wire.verify(intent, claims)?;
        let core = match wire {
            Wire::Offer { core, .. } => core,
            _ => return Err(Error::Malformed),
        };
        if let Some(previous) = seats.insert(core.seat, core) {
            if previous != core {
                return Err(Error::Conflict);
            }
        }
    }
    if seats.values().any(|o| o.behaviors != ic.behaviors) {
        return Ok(Selection::Incompatible(RejectReason::NoCommonBehavior));
    }
    let options: Option<Vec<_>> = seats.values().map(|offer| offer.option.as_ref()).collect();
    let Some(options) = options else {
        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
    };
    let missing = (0..ic.members)
        .filter(|seat| !seats.contains_key(seat))
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Ok(Selection::Pending { missing });
    }
    let mut minimums = ic.minimums;
    let mut required = ic
        .required_recipients
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    for offer in seats.values() {
        minimums.inputs = minimums.inputs.max(offer.minimums.inputs);
        minimums.outputs = minimums.outputs.max(offer.minimums.outputs);
        minimums.psbt_bytes = minimums.psbt_bytes.max(offer.minimums.psbt_bytes);
        required.extend(offer.required_recipients.iter().copied());
    }
    let keys = options.iter().map(|o| o.key.clone()).collect::<Vec<_>>();
    let policy = match project_policy(ic, ic.choice, &keys) {
        Ok(p) => p,
        Err(Error::Unsupported) => return Ok(Selection::Incompatible(RejectReason::NoCommonOffer)),
        Err(e) => return Err(e),
    };
    for (seat, option) in options.iter().enumerate() {
        for (other, key) in keys.iter().enumerate() {
            if seat != other {
                if let KeyBinding::Hd { origin, .. } = key {
                    if !option.peer_origins.accepts(origin) {
                        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
                    }
                }
            }
        }
    }
    let mut recipients = (0..=ic.choice.max_recipient()).collect::<BTreeSet<u8>>();
    let mut limits = Limits::CEILINGS;
    for option in &options {
        recipients.retain(|r| option.recipients.contains(r));
        limits.inputs = limits.inputs.min(option.limits.inputs);
        limits.outputs = limits.outputs.min(option.limits.outputs);
        limits.psbt_bytes = limits.psbt_bytes.min(option.limits.psbt_bytes);
        limits.descriptor_bytes = limits.descriptor_bytes.min(option.limits.descriptor_bytes);
    }
    if recipients.is_empty()
        || !required.is_subset(&recipients)
        || limits.inputs < minimums.inputs
        || limits.outputs < minimums.outputs
        || limits.psbt_bytes < minimums.psbt_bytes
    {
        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
    }
    // A P2MR table has no descriptor and no PSBT sizing fixture: its spends are checked
    // against the type's fixed limits at review (`spend_verification::script::p2mr`).
    let p2mr = ic.choice.p2mr();
    if !p2mr
        && [0, 1].iter().any(|b| {
            policy
                .descriptor(*b)
                .map_or(true, |d| d.len() > limits.descriptor_bytes as usize)
        })
    {
        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
    }
    let recipients = recipients.into_iter().collect::<Vec<_>>();
    let minimum_psbt_bytes = if p2mr {
        0
    } else {
        sizing_fixture(&policy, minimums, &recipients)?
            .serialize()
            .len()
    };
    if minimum_psbt_bytes > limits.psbt_bytes as usize {
        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
    }
    let mut members = Vec::new();
    let mut offer_ids = Vec::new();
    for (seat, offer) in &seats {
        let claim = claims
            .iter()
            .find_map(|w| match w {
                Wire::Claim { core, .. } if core.id() == offer.claim && core.seat == *seat => {
                    Some(core.clone())
                }
                _ => None,
            })
            .ok_or(Error::Dependency)?;
        members.push((claim, keys[*seat as usize].clone()));
        offer_ids.push(offer.id());
    }
    let configuration = Configuration {
        setup: ic.id(),
        choice: ic.choice,
        members,
        limits,
        recipients,
        behaviors: ic.behaviors.clone(),
    };
    // Cross-seat authentication keys are also required to be distinct.
    if Configuration::parse(&configuration.value()).is_err() {
        return Ok(Selection::Incompatible(RejectReason::NoCommonOffer));
    }
    configuration.check(ic, ic.id())?;
    Ok(Selection::Selected(Selected {
        configuration,
        offers: offer_ids,
        policy,
        minimum_psbt_bytes,
    }))
}

/// Recognize a permitted external recipient script, independently of wallet custody.
///
/// Code 5 is a witness v2 output with a 32-byte program (P2MR). Only the Post-quantum
/// profile can agree it ([`Choice::max_recipient`]), so every other table, whose agreed set
/// never holds 5, keeps refusing witness v2 recipients.
pub fn recipient_type(script: &bitcoin::Script) -> Option<u8> {
    if script.is_p2pkh() {
        Some(0)
    } else if script.is_p2sh() {
        Some(1)
    } else if script.is_p2wpkh() {
        Some(2)
    } else if script.is_p2wsh() {
        Some(3)
    } else if script.is_p2tr() {
        Some(4)
    } else if is_p2mr(script) {
        Some(5)
    } else {
        None
    }
}
/// `OP_2 <32 bytes>`: a P2MR output.
fn is_p2mr(script: &bitcoin::Script) -> bool {
    let bytes = script.as_bytes();
    bytes.len() == 34
        && bytes[0] == bitcoin::opcodes::all::OP_PUSHNUM_2.to_u8()
        && bytes[1] == bitcoin::opcodes::all::OP_PUSHBYTES_32.to_u8()
}
fn recipient_template(kind: u8) -> Result<ScriptBuf, Error> {
    use bitcoin::opcodes::all::*;
    let builder = bitcoin::script::Builder::new();
    Ok(match kind {
        0 => builder
            .push_opcode(OP_DUP)
            .push_opcode(OP_HASH160)
            .push_slice([0; 20])
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSIG)
            .into_script(),
        1 => builder
            .push_opcode(OP_HASH160)
            .push_slice([0; 20])
            .push_opcode(OP_EQUAL)
            .into_script(),
        2 => builder.push_int(0).push_slice([0; 20]).into_script(),
        3 => builder.push_int(0).push_slice([0; 32]).into_script(),
        4 => builder
            .push_int(1)
            .push_x_only_key(&crate::spend_verification::script::tr::nums_internal_key())
            .into_script(),
        5 => builder.push_int(2).push_slice([0; 32]).into_script(),
        _ => return Err(Error::Malformed),
    })
}
pub(crate) fn input_metadata(input: &mut bitcoin::psbt::Input, derived: &DerivedPolicy) {
    if let Some(internal) = derived.key_path_internal {
        input.tap_internal_key = Some(internal);
    } else {
        input.witness_script = Some(derived.script.clone());
        input.sighash_type = Some(bitcoin::EcdsaSighashType::All.into());
        input.bip32_derivation = derived.origins.clone();
    }
}
pub(crate) fn output_metadata(output: &mut bitcoin::psbt::Output, derived: &DerivedPolicy) {
    if let Some(internal) = derived.key_path_internal {
        output.tap_internal_key = Some(internal);
    } else {
        output.witness_script = Some(derived.script.clone());
        output.bip32_derivation = derived.origins.clone();
    }
}

/// Internal byte-sizing fixture only. Its placeholder signatures are never spend evidence.
fn sizing_fixture(
    policy: &ThresholdPolicy,
    minimums: Minimums,
    recipients: &[u8],
) -> Result<Psbt, Error> {
    let recipient = recipients
        .iter()
        .copied()
        .map(|r| Ok((r, recipient_template(r)?)))
        .collect::<Result<Vec<_>, Error>>()?
        .into_iter()
        .max_by(|(a, x), (b, y)| x.len().cmp(&y.len()).then_with(|| b.cmp(a)))
        .ok_or(Error::Unsupported)?
        .1;
    let receive = policy.derive(0, 0).map_err(|_| Error::Unsupported)?;
    let change = policy.derive(1, 0).map_err(|_| Error::Unsupported)?;
    let mut outputs = vec![
        TxOut {
            value: Amount::from_sat(1000),
            script_pubkey: recipient
        };
        minimums.outputs as usize - 1
    ];
    outputs.push(TxOut {
        value: Amount::from_sat(
            100_000_000 * minimums.inputs as u64 - 1000 * (minimums.outputs as u64 - 1) - 1000,
        ),
        script_pubkey: change.script_pubkey.clone(),
    });
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..minimums.inputs)
            .map(|j| TxIn {
                previous_output: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: j as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffff_fffe),
                witness: Witness::new(),
            })
            .collect(),
        output: outputs,
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|_| Error::Malformed)?;
    for input in &mut psbt.inputs {
        input.witness_utxo = Some(TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: receive.script_pubkey.clone(),
        });
        input_metadata(input, &receive);
        for key in receive.origins.keys() {
            let (kind, key, value) = if receive.key_path_internal.is_some() {
                (
                    0x13,
                    key.x_only_public_key().0.serialize().to_vec(),
                    vec![0; 64],
                )
            } else {
                (0x02, key.serialize().to_vec(), vec![0; 73])
            };
            // Raw entries intentionally reserve maximum contribution bytes;
            // this fixture is never parsed as a real signed transaction.
            input.unknown.insert(
                bitcoin::psbt::raw::Key {
                    type_value: kind,
                    key,
                },
                value,
            );
        }
    }
    output_metadata(psbt.outputs.last_mut().ok_or(Error::Malformed)?, &change);
    Ok(psbt)
}
