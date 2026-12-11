//! Enforce the agreed complete-operation envelope at wallet intake and signing.
use super::*;
use crate::motion::merge::HeldMotion;
use bitcoin::{psbt::raw::Key, Psbt};
use roundtable_core::spend_verification::script::{wsh::RangedP2wsh, Keychain, OutputOwnership};

use crate::motion::key_path::KeyPathPolicy;
use roundtable_core::spend_verification::script::p2mr::P2mrTable;
use roundtable_core::spend_verification::script::{musig2::RangedMusig2, Cosigner};
use roundtable_p2mr::{AddressSecret, Coordinates, MultisigLeaf, P2mrAddress, P2mrKey};

/// The single public Bitcoin wallet policy installed after formation.
#[derive(Clone, Debug)]
pub(crate) enum OperatingPolicy {
    Script(RangedP2wsh),
    KeyPath(KeyPathPolicy),
    /// A Post-quantum P2MR table, with every accepted device record. Its own spending path
    /// (`crate::table::member::p2mr_spend`) is the only one: every path that needs a script
    /// or key-path policy refuses it.
    P2mr {
        table: P2mrTable,
        network: bitcoin::Network,
        /// The position of the table's one receive address in lane 0's receive keychain: the
        /// newest position where a member's key changed, 0 when the table forms (design §6.8).
        receive: u32,
    },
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

    /// The Post-quantum table of an agreed configuration, with the address secret derived
    /// from the table root. The members' keys are validated together (spec §1.4).
    pub(super) fn from_p2mr(
        configuration: &Configuration,
        network: bitcoin::Network,
        threshold: u8,
        root: &Id,
    ) -> Result<Self, Incompatibility> {
        let members = configuration
            .members
            .iter()
            .map(|(_, binding)| binding.clone())
            .collect::<Vec<_>>();
        let secret = AddressSecret::derive(&configuration.setup, root);
        P2mrTable::new(configuration.setup, threshold, &members, secret, &[])
            .map(|table| Self::P2mr {
                table,
                network,
                receive: 0,
            })
            .map_err(|_| Incompatibility::UnsupportedPolicy)
    }

    /// The checksummed descriptor; a P2MR table has none.
    pub(crate) fn descriptor(&self, branch: Keychain) -> Option<&str> {
        match self {
            Self::Script(p) => Some(p.descriptor(branch)),
            Self::KeyPath(KeyPathPolicy::Musig2(p)) => Some(p.descriptor(branch)),
            Self::KeyPath(KeyPathPolicy::Frost(p)) => Some(p.descriptor(branch)),
            Self::P2mr { .. } => None,
        }
    }

    /// The address at `index` of a keychain. A P2MR table's are those of lane 0: its receive
    /// keychain counts from the table's one receive address (design §6.8), its change
    /// keychain from position 0.
    pub(crate) fn address(&self, branch: Keychain, index: u32) -> Option<bitcoin::Address> {
        match self {
            Self::Script(p) => p.address(branch, index).ok(),
            Self::KeyPath(KeyPathPolicy::Musig2(p)) => p.address(branch, index).ok(),
            Self::KeyPath(KeyPathPolicy::Frost(p)) => p.address(branch, index).ok(),
            Self::P2mr {
                table,
                network,
                receive,
            } => table
                .address(match branch {
                    Keychain::External => Coordinates {
                        keychain: roundtable_p2mr::Keychain::Receive,
                        lane: 0,
                        position: receive.checked_add(index)?,
                    },
                    Keychain::Internal => Coordinates {
                        keychain: roundtable_p2mr::Keychain::Change,
                        lane: 0,
                        position: index,
                    },
                })
                .ok()
                .map(|address| address.address((*network).into())),
        }
    }
}

/// The first receive address (keychain 0, position 0) of every lane of a Post-quantum
/// candidate, in seat order. Each is computed by the table and again from the members' keys
/// through a leaf that must decode back to itself, and the two must agree.
pub(super) fn p2mr_first_addresses(
    configuration: &Configuration,
    network: bitcoin::Network,
    threshold: u8,
    root: &Id,
) -> Result<Vec<bitcoin::Address>, Incompatibility> {
    let OperatingPolicy::P2mr { table, .. } =
        OperatingPolicy::from_p2mr(configuration, network, threshold, root)?
    else {
        return Err(Incompatibility::UnsupportedPolicy);
    };
    let keys = configuration
        .members
        .iter()
        .map(|(_, binding)| match binding {
            KeyBinding::P2mr { static_key, .. } => {
                P2mrKey::from_slice(static_key).map_err(|_| Incompatibility::UnsupportedPolicy)
            }
            _ => Err(Incompatibility::UnsupportedPolicy),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let leaf =
        MultisigLeaf::new(threshold, keys).map_err(|_| Incompatibility::UnsupportedPolicy)?;
    if MultisigLeaf::decode(&leaf.script()).as_ref() != Ok(&leaf) {
        return Err(Incompatibility::ScriptMismatch);
    }
    let secret = AddressSecret::derive(&configuration.setup, root);
    (0..table.members())
        .map(|lane| {
            let at = Coordinates {
                keychain: roundtable_p2mr::Keychain::Receive,
                lane,
                position: 0,
            };
            let address = table
                .address(at)
                .map_err(|_| Incompatibility::ScriptMismatch)?;
            if address.script_pubkey()
                != P2mrAddress::new(leaf.clone(), &secret, at).script_pubkey()
            {
                return Err(Incompatibility::ScriptMismatch);
            }
            Ok(address.address(network.into()))
        })
        .collect()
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
