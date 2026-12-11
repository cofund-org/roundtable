//! Public wallet policies used to check formation limits and receive scripts.

use super::{musig2::RangedMusig2, wsh::RangedP2wsh, Cosigner, Keychain};
use bitcoin::bip32::{ChildNumber, KeySource};
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use bitcoin::{Network, ScriptBuf};
use std::collections::{BTreeMap, BTreeSet};

/// Errors when projecting an agreed wallet account.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PolicyError {
    /// The wallet rejects the supplied policy.
    #[error("invalid wallet policy")]
    Invalid,
    /// Two seats resolve to the same authority.
    #[error("overlapping signing authority")]
    Overlap,
    /// The requested public child cannot be derived.
    #[error("invalid public derivation")]
    Derivation,
}

/// Wallet policy used to project the negotiated payment profile.
#[derive(Clone, Debug)]
pub enum ThresholdPolicy {
    /// Independent ECDSA signatures over the P2WSH witness script.
    P2wsh(RangedP2wsh),
    /// An n-of-n MuSig2 key-path wallet.
    Musig2(RangedMusig2),
    /// A Post-quantum P2MR table: one k-of-n SHRINCS leaf. Its addresses need the table's
    /// address secret, which selection does not hold, so only the threshold is projected.
    P2mr {
        /// Signatures needed to spend.
        threshold: u8,
    },
}

/// Public script and key origins at one wallet address.
#[derive(Clone, Debug)]
pub struct DerivedPolicy {
    /// Output script funded at this address.
    pub script_pubkey: ScriptBuf,
    /// P2WSH witness script, empty for a key-path spend.
    pub script: ScriptBuf,
    /// Public key sources used for PSBT size projection.
    pub origins: BTreeMap<PublicKey, KeySource>,
    /// MuSig2 internal key before the Taproot tweak.
    pub key_path_internal: Option<XOnlyPublicKey>,
}

fn keychain(branch: u32) -> Result<Keychain, PolicyError> {
    match branch {
        0 => Ok(Keychain::External),
        1 => Ok(Keychain::Internal),
        _ => Err(PolicyError::Derivation),
    }
}

impl ThresholdPolicy {
    /// Construct the HD script wallet after checking independent account authority.
    pub fn p2wsh(
        network: Network,
        threshold: u8,
        keys: Vec<Cosigner>,
    ) -> Result<Self, PolicyError> {
        let mut points = BTreeSet::new();
        for parent in &keys {
            if !points.insert(parent.account_xpub().public_key.x_only_public_key().0) {
                return Err(PolicyError::Overlap);
            }
            // Two apparently different exports can name the same signing authority
            // when one account derives the other through public children.
            for child in &keys {
                let parent_path = parent.account_derivation().as_ref();
                let child_path = child.account_derivation().as_ref();
                if parent.master_fingerprint() != child.master_fingerprint()
                    || child_path.len() <= parent_path.len()
                    || !child_path.starts_with(parent_path)
                {
                    continue;
                }
                let suffix = &child_path[parent_path.len()..];
                if suffix.iter().any(ChildNumber::is_hardened) {
                    continue;
                }
                let derived = parent
                    .account_xpub()
                    .derive_pub(crate::crypto::verifier(), &suffix)
                    .map_err(|_| PolicyError::Derivation)?;
                let claimed = child.account_xpub();
                if derived.chain_code == claimed.chain_code
                    && derived.public_key.x_only_public_key().0
                        == claimed.public_key.x_only_public_key().0
                {
                    return Err(PolicyError::Overlap);
                }
            }
        }
        let wallet = RangedP2wsh::new(network, u16::from(threshold), keys)
            .map_err(|_| PolicyError::Invalid)?;
        let policy = Self::P2wsh(wallet);
        policy.derive(0, 0)?;
        policy.derive(1, 0)?;
        Ok(policy)
    }

    /// Build the aggregate wallet from every seat’s HD account.
    pub fn musig2(network: Network, keys: Vec<Cosigner>) -> Result<Self, PolicyError> {
        RangedMusig2::new(network, keys)
            .map(Self::Musig2)
            .map_err(|_| PolicyError::Invalid)
    }

    /// Number of members required to sign this payment.
    pub fn threshold(&self) -> u8 {
        let threshold = match self {
            Self::P2wsh(wallet) => wallet.threshold(),
            Self::Musig2(wallet) => wallet.threshold(),
            Self::P2mr { threshold } => u16::from(*threshold),
        };
        u8::try_from(threshold).expect("wallet policies admit at most twenty seats")
    }

    /// The wallet’s checksummed receiving or change descriptor.
    pub fn descriptor(&self, branch: u32) -> Result<&str, PolicyError> {
        let chain = keychain(branch)?;
        Ok(match self {
            Self::P2wsh(wallet) => wallet.descriptor(chain),
            Self::Musig2(wallet) => wallet.descriptor(chain),
            Self::P2mr { .. } => return Err(PolicyError::Invalid),
        })
    }

    /// Derive one address and its public PSBT metadata.
    pub fn derive(&self, branch: u32, index: u32) -> Result<DerivedPolicy, PolicyError> {
        let chain = keychain(branch)?;
        let path = [
            ChildNumber::from_normal_idx(branch).map_err(|_| PolicyError::Derivation)?,
            ChildNumber::from_normal_idx(index).map_err(|_| PolicyError::Derivation)?,
        ];
        match self {
            Self::P2wsh(wallet) => {
                let script = wallet
                    .witness_script(chain, index)
                    .map_err(|_| PolicyError::Derivation)?;
                let mut unique = BTreeSet::new();
                let mut origins = BTreeMap::new();
                for key in wallet.account_cosigners() {
                    let derived = key
                        .account_xpub()
                        .derive_pub(crate::crypto::verifier(), &path)
                        .map_err(|_| PolicyError::Derivation)?
                        .public_key;
                    if !unique.insert(derived.x_only_public_key().0) {
                        return Err(PolicyError::Overlap);
                    }
                    origins.insert(
                        derived,
                        (
                            key.master_fingerprint(),
                            key.account_derivation().extend(path),
                        ),
                    );
                }
                Ok(DerivedPolicy {
                    script_pubkey: script.to_p2wsh(),
                    script,
                    origins,
                    key_path_internal: None,
                })
            }
            Self::Musig2(wallet) => {
                let script_pubkey = wallet
                    .script_pubkey(chain, index)
                    .map_err(|_| PolicyError::Derivation)?;
                let internal = wallet
                    .internal_key(chain, index)
                    .map_err(|_| PolicyError::Derivation)?;
                let origins = wallet
                    .account_cosigners()
                    .iter()
                    .map(|key| {
                        (
                            key.account_xpub().public_key,
                            (key.master_fingerprint(), key.account_derivation().clone()),
                        )
                    })
                    .collect();
                Ok(DerivedPolicy {
                    script_pubkey,
                    script: ScriptBuf::new(),
                    origins,
                    key_path_internal: Some(internal),
                })
            }
            Self::P2mr { .. } => Err(PolicyError::Derivation),
        }
    }
}
