//! Enforce the agreed complete-operation envelope at wallet intake and signing.
use super::*;
use crate::motion::merge::HeldMotion;
use bitcoin::{psbt::raw::Key, Psbt};
use roundtable_core::spend_verification::script::{wsh::RangedP2wsh, Keychain, OutputOwnership};

use crate::motion::key_path::KeyPathPolicy;
use roundtable_core::spend_verification::script::{musig2::RangedMusig2, Cosigner};

/// The single public Bitcoin wallet policy installed after formation.
#[derive(Clone, Debug)]
pub(crate) enum OperatingPolicy {
    Script(RangedP2wsh),
    KeyPath(KeyPathPolicy),
}

impl OperatingPolicy {
    /// Construct the same HD wallet policy for admission and activation.
    pub(super) fn from_hd(
        configuration: &Configuration,
        network: bitcoin::Network,
        threshold: u16,
    ) -> Result<Self, Incompatibility> {
        let keys = configuration
            .members
            .iter()
            .map(|(_, binding)| match binding {
                KeyBinding::Hd {
                    xpub,
                    fingerprint,
                    origin,
                } => Ok(Cosigner::new(*fingerprint, origin.clone(), *xpub)),
                _ => Err(Incompatibility::UnsupportedPolicy),
            })
            .collect::<Result<Vec<_>, _>>()?;
        match configuration.choice {
            Choice::P2wshHd => RangedP2wsh::new(network, threshold, keys)
                .map(Self::Script)
                .map_err(|_| Incompatibility::UnsupportedPolicy),
            Choice::Musig2Tally if usize::from(threshold) == keys.len() => {
                RangedMusig2::new(network, keys)
                    .map(|p| Self::KeyPath(KeyPathPolicy::Musig2(p)))
                    .map_err(|_| Incompatibility::UnsupportedPolicy)
            }
            _ => Err(Incompatibility::UnsupportedPolicy),
        }
    }

    pub(crate) fn descriptor(&self, branch: Keychain) -> &str {
        match self {
            Self::Script(p) => p.descriptor(branch),
            Self::KeyPath(KeyPathPolicy::Musig2(p)) => p.descriptor(branch),
            Self::KeyPath(KeyPathPolicy::Frost(p)) => p.descriptor(branch),
        }
    }

    pub(crate) fn address(&self, branch: Keychain, index: u32) -> Option<bitcoin::Address> {
        match self {
            Self::Script(p) => p.address(branch, index).ok(),
            Self::KeyPath(KeyPathPolicy::Musig2(p)) => p.address(branch, index).ok(),
            Self::KeyPath(KeyPathPolicy::Frost(p)) => p.address(branch, index).ok(),
        }
    }
}

/// Check an already Bitcoin-validated software operation against the unanimous
/// limits, including room for every participant's maximum-size signing cells.
pub(crate) fn check_operating(
    configuration: &Configuration,
    profile: &RangedP2wsh,
    held: &HeldMotion,
) -> Result<(), Error> {
    let raw = held.psbt_bytes();
    if raw.len() > configuration.limits.psbt_bytes as usize {
        return Err(Error::Bounds);
    }
    let mut psbt = Psbt::deserialize(raw).map_err(|_| Error::Malformed)?;
    if psbt.inputs.len() > configuration.limits.inputs as usize
        || psbt.outputs.len() > configuration.limits.outputs as usize
    {
        return Err(Error::Bounds);
    }
    let review = profile
        .review_payment(held.baseline())
        .map_err(|_| Error::Malformed)?;
    for output in review.outputs() {
        if matches!(
            output.ownership(),
            OutputOwnership::Owned {
                keychain: Keychain::Internal,
                ..
            }
        ) {
            continue;
        }
        let recipient = recipient_type(&output.txout().script_pubkey).ok_or(Error::Unsupported)?;
        if !configuration.recipients.contains(&recipient) {
            return Err(Error::Unsupported);
        }
    }
    // Size-only placeholders never leave this function or become admitted PSBTs.
    for input in &mut psbt.inputs {
        input.partial_sigs.clear();
        for public in input.bip32_derivation.keys() {
            input.unknown.insert(
                Key {
                    type_value: 2,
                    key: public.serialize().to_vec(),
                },
                vec![0; 73],
            );
        }
    }
    if psbt.serialize().len() > configuration.limits.psbt_bytes as usize {
        return Err(Error::Bounds);
    }
    Ok(())
}

/// Enforce the approved size and recipient envelope for a reviewed key-path spend.
pub(crate) fn check_operating_key_path(
    configuration: &Configuration,
    held: &crate::motion::HeldKeyPath,
) -> Result<(), Error> {
    let psbt = &held.psbt;
    if psbt.serialize().len() > configuration.limits.psbt_bytes as usize {
        return Err(Error::Bounds);
    }
    if psbt.inputs.len() > configuration.limits.inputs as usize
        || psbt.outputs.len() > configuration.limits.outputs as usize
    {
        return Err(Error::Bounds);
    }
    for output in held.payment.outputs() {
        if matches!(
            output.ownership(),
            OutputOwnership::Owned {
                keychain: Keychain::Internal,
                ..
            }
        ) {
            continue;
        }
        let recipient = recipient_type(&output.txout().script_pubkey).ok_or(Error::Unsupported)?;
        if !configuration.recipients.contains(&recipient) {
            return Err(Error::Unsupported);
        }
    }
    Ok(())
}
