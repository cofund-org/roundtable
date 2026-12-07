//! Native P2WSH `sortedmulti` descriptors, setup, and PSBT primitives.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::str::FromStr;

pub use crate::spend_verification::script::common::Cosigner;
pub use crate::spend_verification::script::common::Keychain;

use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::{Address, Network, NetworkKind, ScriptBuf};
use miniscript::descriptor::{
    DefiniteDescriptorKey, Descriptor, DescriptorPublicKey, DescriptorXKey, Wildcard, WshInner,
};
use miniscript::miniscript::limits::MAX_PUBKEYS_PER_MULTISIG;

mod psbt;
pub mod psbt_diff;

pub use psbt::{
    AdmittedFinalizedPsbt, AdmittedPartialPsbt, AdmittedPsbt, InputEvidence, OutputOwnership,
    OutputReview, PaymentReview, PsbtError, SigningTask, MAX_ADMITTED_INPUTS, MAX_ADMITTED_OUTPUTS,
    MAX_ADMITTED_PARTIAL_PSBTS, MAX_ADMITTED_PSBT_BYTES,
};
pub use psbt_diff::{
    preserves_extension_fields, psbt_field_loss, PsbtFieldChange, PsbtFieldDelta, PsbtFieldLoss,
};

/// Maximum number of signers admitted by the ranged native-P2WSH profile.
///
/// This is Bitcoin's `CHECKMULTISIG` consensus limit, as enforced by
/// rust-miniscript for `wsh(sortedmulti(...))`.
pub const MAX_SIGNERS: usize = MAX_PUBKEYS_PER_MULTISIG;

/// Maximum account-Xpub depth that leaves room for branch and wildcard children.
pub const MAX_ACCOUNT_XPUB_DEPTH: u8 = u8::MAX - 2;

/// Maximum UTF-8 byte length accepted for one public descriptor branch.
///
/// 128 KiB accommodates the complete 20-key profile even when every account
/// Xpub carries the maximum supported depth-253 origin using the longest
/// canonical child spelling. The limit is checked before Miniscript parses the
/// descriptor. It is a mechanism resource-admission bound, not a Bitcoin
/// consensus limit.
pub const MAX_DESCRIPTOR_BYTES: usize = 128 * 1024;

/// Failure to construct, import, or derive the ranged native-P2WSH profile.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ProfileError {
    /// A descriptor string is empty.
    EmptyDescriptor {
        /// Branch containing the invalid descriptor.
        keychain: Keychain,
    },
    /// A descriptor exceeds the pre-parse resource bound.
    DescriptorTooLarge {
        /// Branch containing the oversized descriptor.
        keychain: Keychain,
        /// Observed UTF-8 byte length.
        actual: usize,
        /// Maximum accepted UTF-8 byte length.
        maximum: usize,
    },
    /// An account Xpub leaves no BIP32 depth for both required child steps.
    AccountXpubDepthTooLarge {
        /// Branch containing the over-deep account Xpub.
        keychain: Keychain,
        /// Observed account-Xpub depth.
        actual: u8,
        /// Maximum account-Xpub depth supported by the ranged profile.
        maximum: u8,
    },
    /// A descriptor cannot be parsed as a public descriptor.
    MalformedDescriptor {
        /// Branch containing the invalid descriptor.
        keychain: Keychain,
    },
    /// A descriptor is not native `wsh(sortedmulti(...))`.
    UnsupportedDescriptor {
        /// Branch containing the unsupported descriptor.
        keychain: Keychain,
    },
    /// A descriptor has an invalid threshold or signer count.
    InvalidQuorum {
        /// Branch containing the invalid quorum.
        keychain: Keychain,
    },
    /// A construction or import request has an invalid number of signers.
    InvalidSignerCount {
        /// Number of supplied signers.
        actual: usize,
    },
    /// A construction request has an invalid threshold.
    InvalidThreshold {
        /// Requested signature threshold.
        threshold: u16,
        /// Number of supplied signers.
        signer_count: usize,
    },
    /// A descriptor key is not a single public account Xpub.
    UnsupportedKey {
        /// Branch containing the unsupported key.
        keychain: Keychain,
    },
    /// A descriptor account Xpub does not carry a complete origin.
    MissingOrigin {
        /// Branch containing the key without an origin.
        keychain: Keychain,
    },
    /// An origin path depth does not match its account Xpub depth.
    OriginDepthMismatch {
        /// Branch containing the inconsistent origin.
        keychain: Keychain,
    },
    /// A root Xpub origin carries the wrong master fingerprint.
    RootOriginFingerprintMismatch {
        /// Branch containing the inconsistent root origin.
        keychain: Keychain,
    },
    /// A root Xpub carries non-root BIP32 parent or child metadata.
    InvalidRootXpubMetadata {
        /// Branch containing the malformed root Xpub.
        keychain: Keychain,
    },
    /// A depth-one Xpub does not name its claimed master as its parent.
    OriginParentFingerprintMismatch {
        /// Branch containing the inconsistent parent fingerprint.
        keychain: Keychain,
    },
    /// An origin path ends at a different child than its account Xpub.
    OriginChildMismatch {
        /// Branch containing the inconsistent origin.
        keychain: Keychain,
    },
    /// Two different account Xpubs claim the same complete origin.
    DuplicateOrigin {
        /// Branch containing the ambiguous origin.
        keychain: Keychain,
    },
    /// A descriptor account Xpub belongs to the wrong network kind.
    NetworkMismatch {
        /// Branch containing the mismatched key.
        keychain: Keychain,
    },
    /// A descriptor does not use exactly `/0/*` or `/1/*` as appropriate.
    InvalidBranchPath {
        /// Branch containing the invalid derivation suffix.
        keychain: Keychain,
    },
    /// A descriptor repeats one account Xpub.
    DuplicateAccountXpub {
        /// Branch containing the repeated account Xpub.
        keychain: Keychain,
    },
    /// Two signer slots reuse one x-only account-root authority.
    DuplicateSignerAuthority {
        /// Branch containing the duplicate signer authority.
        keychain: Keychain,
    },
    /// The external and internal descriptors do not describe one policy.
    DescriptorPairMismatch,
    /// The derivation index is not an unhardened BIP32 child.
    DerivationIndexOutOfRange,
    /// A descriptor that passed profile validation could not be derived.
    DescriptorDerivation,
}

impl fmt::Display for ProfileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDescriptor { keychain } => {
                write!(formatter, "{keychain} descriptor is empty")
            }
            Self::DescriptorTooLarge {
                keychain,
                actual,
                maximum,
            } => write!(
                formatter,
                "{keychain} descriptor is {actual} bytes, exceeding the {maximum}-byte limit"
            ),
            Self::AccountXpubDepthTooLarge {
                keychain,
                actual,
                maximum,
            } => write!(
                formatter,
                "{keychain} descriptor account Xpub depth {actual} exceeds {maximum}"
            ),
            Self::MalformedDescriptor { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor is malformed or contains private keys"
                )
            }
            Self::UnsupportedDescriptor { keychain } => write!(
                formatter,
                "{keychain} descriptor is not native wsh(sortedmulti(...))"
            ),
            Self::InvalidQuorum { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor has an invalid multisig quorum"
                )
            }
            Self::InvalidSignerCount { actual } => write!(
                formatter,
                "signer count {actual} is outside the supported range 2..={MAX_SIGNERS}"
            ),
            Self::InvalidThreshold {
                threshold,
                signer_count,
            } => write!(
                formatter,
                "threshold {threshold} is outside the valid range 1..={signer_count}"
            ),
            Self::UnsupportedKey { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor has a non-account-Xpub key"
                )
            }
            Self::MissingOrigin { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor has an account Xpub without an origin"
                )
            }
            Self::OriginDepthMismatch { keychain } => write!(
                formatter,
                "{keychain} descriptor has an origin depth inconsistent with its account Xpub"
            ),
            Self::RootOriginFingerprintMismatch { keychain } => write!(
                formatter,
                "{keychain} descriptor has a root origin fingerprint inconsistent with its Xpub"
            ),
            Self::InvalidRootXpubMetadata { keychain } => write!(
                formatter,
                "{keychain} descriptor has invalid BIP32 root Xpub metadata"
            ),
            Self::OriginParentFingerprintMismatch { keychain } => write!(
                formatter,
                "{keychain} descriptor has a depth-one Xpub inconsistent with its master origin"
            ),
            Self::OriginChildMismatch { keychain } => write!(
                formatter,
                "{keychain} descriptor has an origin child inconsistent with its account Xpub"
            ),
            Self::DuplicateOrigin { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor repeats one account origin"
                )
            }
            Self::NetworkMismatch { keychain } => {
                write!(
                    formatter,
                    "{keychain} descriptor has an Xpub for another network kind"
                )
            }
            Self::InvalidBranchPath { keychain } => write!(
                formatter,
                "{keychain} descriptor has the wrong ranged branch suffix"
            ),
            Self::DuplicateAccountXpub { keychain } => {
                write!(formatter, "{keychain} descriptor repeats an account Xpub")
            }
            Self::DuplicateSignerAuthority { keychain } => write!(
                formatter,
                "{keychain} descriptor reuses an x-only signer authority"
            ),
            Self::DescriptorPairMismatch => formatter.write_str(
                "external and internal descriptors have different quorums, keys, or origins",
            ),
            Self::DerivationIndexOutOfRange => {
                formatter.write_str("derivation index is not an unhardened BIP32 child")
            }
            Self::DescriptorDerivation => {
                formatter.write_str("validated descriptor derivation failed")
            }
        }
    }
}

impl Error for ProfileError {}

/// Validated public external and internal ranged native-P2WSH descriptors.
///
/// This type owns no private key, wallet state, chain state, or PSBT. Its
/// portable representation is the pair of standard descriptor strings
/// returned by [`Self::descriptor`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RangedP2wsh {
    network: Network,
    external: Descriptor<DescriptorPublicKey>,
    external_text: String,
    internal: Descriptor<DescriptorPublicKey>,
    internal_text: String,
    threshold: u16,
    signer_count: usize,
    account_cosigners: Vec<Cosigner>,
}

impl RangedP2wsh {
    /// Construct a descriptor pair from public account keys and origins.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] if the quorum is invalid, an account Xpub is
    /// for the wrong network kind, or a signer is duplicated.
    pub fn new(
        network: Network,
        threshold: u16,
        cosigners: Vec<Cosigner>,
    ) -> Result<Self, ProfileError> {
        if !(2..=MAX_SIGNERS).contains(&cosigners.len()) {
            return Err(ProfileError::InvalidSignerCount {
                actual: cosigners.len(),
            });
        }
        if threshold == 0 || usize::from(threshold) > cosigners.len() {
            return Err(ProfileError::InvalidThreshold {
                threshold,
                signer_count: cosigners.len(),
            });
        }

        let external = descriptor_from_cosigners(threshold, &cosigners, Keychain::External)?;
        let internal = descriptor_from_cosigners(threshold, &cosigners, Keychain::Internal)?;
        Self::from_parsed(network, external, internal)
    }

    /// Import and validate standard public descriptor strings.
    ///
    /// Checksums are accepted and verified when present. Returned descriptor
    /// strings are canonical and always include their checksum.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError`] if either descriptor is malformed, outside the
    /// exact supported profile, or inconsistent with the other branch.
    pub fn from_descriptors(
        network: Network,
        external_descriptor: &str,
        internal_descriptor: &str,
    ) -> Result<Self, ProfileError> {
        let external = parse_descriptor(external_descriptor, Keychain::External)?;
        let internal = parse_descriptor(internal_descriptor, Keychain::Internal)?;
        Self::from_parsed(network, external, internal)
    }

    /// Return the rust-bitcoin network used for address derivation.
    pub fn network(&self) -> Network {
        self.network
    }

    /// Return the number of signatures required by every input.
    pub fn threshold(&self) -> u16 {
        self.threshold
    }

    /// Return the number of distinct signer authorities.
    pub fn signer_count(&self) -> usize {
        self.signer_count
    }

    /// Return an owned projection of the validated account-Xpub roster.
    ///
    /// Records are ordered by raw serialized account Xpub, exactly like the
    /// canonical descriptor expressions, and retain every complete BIP32
    /// origin. The returned vector is detached from this policy; constructing
    /// another policy from it still runs the complete profile validation.
    pub fn account_cosigners(&self) -> Vec<Cosigner> {
        self.account_cosigners.clone()
    }

    /// Return one canonical public descriptor including its checksum.
    pub fn descriptor(&self, keychain: Keychain) -> &str {
        match keychain {
            Keychain::External => &self.external_text,
            Keychain::Internal => &self.internal_text,
        }
    }


    /// Derive one standard native-P2WSH address.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::DerivationIndexOutOfRange`] for an index at or
    /// above `2^31`, or [`ProfileError::DescriptorDerivation`] if the validated
    /// descriptor cannot be derived.
    pub fn address(
        &self,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Result<Address, ProfileError> {
        self.derived_descriptor(keychain, derivation_index)?
            .address(self.network)
            .map_err(|_| ProfileError::DescriptorDerivation)
    }

    /// Derive one standard native-P2WSH script pubkey.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::DerivationIndexOutOfRange`] for an index at or
    /// above `2^31`, or [`ProfileError::DescriptorDerivation`] if the validated
    /// descriptor cannot be derived.
    pub fn script_pubkey(
        &self,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Result<ScriptBuf, ProfileError> {
        Ok(self
            .derived_descriptor(keychain, derivation_index)?
            .script_pubkey())
    }

    /// Derive the `sortedmulti` witness script for one address.
    ///
    /// # Errors
    ///
    /// Returns [`ProfileError::DerivationIndexOutOfRange`] for an index at or
    /// above `2^31`, or [`ProfileError::DescriptorDerivation`] if the validated
    /// descriptor cannot be derived.
    pub fn witness_script(
        &self,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Result<ScriptBuf, ProfileError> {
        self.derived_descriptor(keychain, derivation_index)?
            .explicit_script()
            .map_err(|_| ProfileError::DescriptorDerivation)
    }

    fn from_parsed(
        network: Network,
        external: Descriptor<DescriptorPublicKey>,
        internal: Descriptor<DescriptorPublicKey>,
    ) -> Result<Self, ProfileError> {
        let external_profile = inspect_branch(&external, network, Keychain::External)?;
        let internal_profile = inspect_branch(&internal, network, Keychain::Internal)?;

        if external_profile.threshold != internal_profile.threshold
            || external_profile.keys != internal_profile.keys
        {
            return Err(ProfileError::DescriptorPairMismatch);
        }

        let threshold =
            u16::try_from(external_profile.threshold).map_err(|_| ProfileError::InvalidQuorum {
                keychain: Keychain::External,
            })?;
        let signer_count = external_profile.keys.len();
        let external =
            canonicalize_descriptor(external, usize::from(threshold), Keychain::External)?;
        let internal =
            canonicalize_descriptor(internal, usize::from(threshold), Keychain::Internal)?;
        let account_cosigners = project_account_cosigners(&external, Keychain::External)?;

        let external_text = external.to_string();
        let internal_text = internal.to_string();
        if external_text == internal_text {
            return Err(ProfileError::DescriptorPairMismatch);
        }

        Ok(Self {
            network,
            external,
            external_text,
            internal,
            internal_text,
            threshold,
            signer_count,
            account_cosigners,
        })
    }

    fn derived_descriptor(
        &self,
        keychain: Keychain,
        derivation_index: u32,
    ) -> Result<Descriptor<DefiniteDescriptorKey>, ProfileError> {
        if ChildNumber::from_normal_idx(derivation_index).is_err() {
            return Err(ProfileError::DerivationIndexOutOfRange);
        }
        let descriptor = match keychain {
            Keychain::External => &self.external,
            Keychain::Internal => &self.internal,
        };
        descriptor
            .at_derivation_index(derivation_index)
            .map_err(|_| ProfileError::DescriptorDerivation)
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct SignerIdentity {
    xpub: [u8; 78],
    origin_fingerprint: [u8; 4],
    origin_path: DerivationPath,
}

struct BranchProfile {
    threshold: usize,
    keys: BTreeSet<SignerIdentity>,
}

fn descriptor_from_cosigners(
    threshold: u16,
    cosigners: &[Cosigner],
    keychain: Keychain,
) -> Result<Descriptor<DescriptorPublicKey>, ProfileError> {
    let branch = ChildNumber::from_normal_idx(keychain.index())
        .map_err(|_| ProfileError::InvalidBranchPath { keychain })?;
    let keys = cosigners
        .iter()
        .map(|cosigner| {
            DescriptorPublicKey::XPub(DescriptorXKey {
                origin: Some((
                    cosigner.master_fingerprint,
                    cosigner.account_derivation.clone(),
                )),
                xkey: cosigner.account_xpub,
                derivation_path: DerivationPath::from(vec![branch]),
                wildcard: Wildcard::Unhardened,
            })
        })
        .collect();
    Descriptor::new_wsh_sortedmulti(usize::from(threshold), keys)
        .map_err(|_| ProfileError::InvalidQuorum { keychain })
}

fn parse_descriptor(
    descriptor: &str,
    keychain: Keychain,
) -> Result<Descriptor<DescriptorPublicKey>, ProfileError> {
    if descriptor.is_empty() {
        return Err(ProfileError::EmptyDescriptor { keychain });
    }
    if descriptor.len() > MAX_DESCRIPTOR_BYTES {
        return Err(ProfileError::DescriptorTooLarge {
            keychain,
            actual: descriptor.len(),
            maximum: MAX_DESCRIPTOR_BYTES,
        });
    }
    if let Some(actual) = lexical_sortedmulti_signer_count(descriptor, "wsh(sortedmulti(") {
        if actual > MAX_SIGNERS {
            return Err(ProfileError::InvalidSignerCount { actual });
        }
    }
    Descriptor::from_str(descriptor).map_err(|_| ProfileError::MalformedDescriptor { keychain })
}

fn lexical_sortedmulti_signer_count(descriptor: &str, prefix: &str) -> Option<usize> {
    let body = descriptor
        .split_once('#')
        .map_or(descriptor, |(body, _)| body);
    let inner = body.strip_prefix(prefix)?.strip_suffix("))")?;
    let (_, keys) = inner.split_once(',')?;
    (!keys.is_empty()).then(|| keys.split(',').count())
}

fn canonicalize_descriptor(
    descriptor: Descriptor<DescriptorPublicKey>,
    threshold: usize,
    keychain: Keychain,
) -> Result<Descriptor<DescriptorPublicKey>, ProfileError> {
    let Descriptor::Wsh(wsh) = descriptor else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    let WshInner::SortedMulti(sorted) = wsh.as_inner() else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    let mut keyed = sorted
        .pks()
        .iter()
        .cloned()
        .map(|key| match &key {
            DescriptorPublicKey::XPub(xpub) => Ok((xpub.xkey.encode(), key)),
            DescriptorPublicKey::Single(_) | DescriptorPublicKey::MultiXPub(_) => {
                Err(ProfileError::UnsupportedKey { keychain })
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    keyed.sort_unstable_by_key(|(encoded, _)| *encoded);
    let keys = keyed.into_iter().map(|(_, key)| key).collect();
    Descriptor::new_wsh_sortedmulti(threshold, keys)
        .map_err(|_| ProfileError::InvalidQuorum { keychain })
}

fn project_account_cosigners(
    descriptor: &Descriptor<DescriptorPublicKey>,
    keychain: Keychain,
) -> Result<Vec<Cosigner>, ProfileError> {
    let Descriptor::Wsh(wsh) = descriptor else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    let WshInner::SortedMulti(sorted) = wsh.as_inner() else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    sorted
        .pks()
        .iter()
        .map(|key| {
            let DescriptorPublicKey::XPub(xpub) = key else {
                return Err(ProfileError::UnsupportedKey { keychain });
            };
            let Some((fingerprint, path)) = &xpub.origin else {
                return Err(ProfileError::MissingOrigin { keychain });
            };
            Ok(Cosigner::new(*fingerprint, path.clone(), xpub.xkey))
        })
        .collect()
}

fn inspect_branch(
    descriptor: &Descriptor<DescriptorPublicKey>,
    network: Network,
    keychain: Keychain,
) -> Result<BranchProfile, ProfileError> {
    let Descriptor::Wsh(wsh) = descriptor else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    let WshInner::SortedMulti(sorted) = wsh.as_inner() else {
        return Err(ProfileError::UnsupportedDescriptor { keychain });
    };
    if !(2..=MAX_SIGNERS).contains(&sorted.n()) || sorted.k() == 0 || sorted.k() > sorted.n() {
        return Err(ProfileError::InvalidQuorum { keychain });
    }

    let expected_network = NetworkKind::from(network);
    let expected_path = [ChildNumber::from_normal_idx(keychain.index())
        .map_err(|_| ProfileError::InvalidBranchPath { keychain })?];
    let mut by_xpub = BTreeMap::new();
    let mut x_only_roots = BTreeSet::new();
    let mut origins = BTreeSet::new();
    let mut keys = BTreeSet::new();

    for key in sorted.pks() {
        let DescriptorPublicKey::XPub(xpub) = key else {
            return Err(ProfileError::UnsupportedKey { keychain });
        };
        if xpub.xkey.depth > MAX_ACCOUNT_XPUB_DEPTH {
            return Err(ProfileError::AccountXpubDepthTooLarge {
                keychain,
                actual: xpub.xkey.depth,
                maximum: MAX_ACCOUNT_XPUB_DEPTH,
            });
        }
        if xpub.xkey.network != expected_network {
            return Err(ProfileError::NetworkMismatch { keychain });
        }
        if xpub.wildcard != Wildcard::Unhardened || xpub.derivation_path.as_ref() != expected_path {
            return Err(ProfileError::InvalidBranchPath { keychain });
        }
        let Some((fingerprint, origin_path)) = &xpub.origin else {
            return Err(ProfileError::MissingOrigin { keychain });
        };
        let encoded = xpub.xkey.encode();
        if by_xpub.insert(encoded, ()).is_some() {
            return Err(ProfileError::DuplicateAccountXpub { keychain });
        }
        if !x_only_roots.insert(xpub.xkey.public_key.x_only_public_key().0.serialize()) {
            return Err(ProfileError::DuplicateSignerAuthority { keychain });
        }
        if usize::from(xpub.xkey.depth) != origin_path.len() {
            return Err(ProfileError::OriginDepthMismatch { keychain });
        }
        if xpub.xkey.depth == 0 {
            if xpub.xkey.parent_fingerprint != Fingerprint::from([0; 4])
                || u32::from(xpub.xkey.child_number) != 0
            {
                return Err(ProfileError::InvalidRootXpubMetadata { keychain });
            }
            if xpub.xkey.fingerprint() != *fingerprint {
                return Err(ProfileError::RootOriginFingerprintMismatch { keychain });
            }
        } else {
            if origin_path.as_ref().last().copied() != Some(xpub.xkey.child_number) {
                return Err(ProfileError::OriginChildMismatch { keychain });
            }
            if xpub.xkey.depth == 1 && xpub.xkey.parent_fingerprint != *fingerprint {
                return Err(ProfileError::OriginParentFingerprintMismatch { keychain });
            }
        }
        if !origins.insert((fingerprint.to_bytes(), origin_path.clone())) {
            return Err(ProfileError::DuplicateOrigin { keychain });
        }
        keys.insert(SignerIdentity {
            xpub: encoded,
            origin_fingerprint: fingerprint.to_bytes(),
            origin_path: origin_path.clone(),
        });
    }

    Ok(BranchProfile {
        threshold: sorted.k(),
        keys,
    })
}
