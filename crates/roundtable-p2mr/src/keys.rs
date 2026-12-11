//! Key derivation and validation (spec §1).

use bitcoin::bip32::{ChildNumber, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use roundtable_shrincs::cache::TreeCache;
use roundtable_shrincs::{self as shrincs, PublicKey, SecretKey, Structure};
use zeroize::Zeroizing;

use crate::hashes::hmac_sha512;
use crate::Error;

/// Byte size of a P2MR SHRINCS key: the type byte and the 48-byte SHRINCS public key.
pub const KEY_SIZE: usize = 49;
/// The key type of a plain SHRINCS key in the `0xc2` leaf.
pub const KEY_TYPE_SHRINCS: u8 = 0x01;
/// Byte size of a device id.
pub const DEVICE_ID_SIZE: usize = 20;
/// Byte size of a setup id.
pub const SETUP_ID_SIZE: usize = 32;
/// The structure of a static key: balanced, depth 16.
pub const STATIC_STRUCTURE: [u8; 2] = [0x01, 0x10];
/// The depth whose nodes a static key's tree cache keeps.
pub const STATIC_CACHE_DEPTH: u8 = 10;
/// The number of stateful signatures of a static key.
pub const STATIC_CAPACITY: u64 = 1 << 16;

/// A setup id: the table's 32-byte identifier.
pub type SetupId = [u8; SETUP_ID_SIZE];

/// A device id: 20 bytes drawn from the platform's CSPRNG when a seat is created and on every
/// restore, detected rollback or detected clone. Public.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct DeviceId(pub [u8; DEVICE_ID_SIZE]);

/// The account key `a`: the private scalar of `m/360'/1'/0'` of the table's recovery words.
pub struct AccountKey(Zeroizing<[u8; 32]>);

impl AccountKey {
    /// Derives the account key from the 64-byte BIP-39 seed of the table's recovery words (empty
    /// passphrase).
    pub fn from_bip39_seed(seed: &[u8; 64]) -> Self {
        let secp = Secp256k1::signing_only();
        let master = Xpriv::new_master(NetworkKind::Test, seed).expect("a 64-byte seed is valid");
        let path = [
            ChildNumber::from_hardened_idx(360).expect("valid index"),
            ChildNumber::from_hardened_idx(1).expect("valid index"),
            ChildNumber::from_hardened_idx(0).expect("valid index"),
        ];
        let account = master
            .derive_priv(&secp, &path)
            .expect("hardened derivation");
        AccountKey(Zeroizing::new(account.private_key.secret_bytes()))
    }

    /// Wraps a raw account key, for tests and vectors.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        AccountKey(Zeroizing::new(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `seed(role, dev)` of spec §1.2.
    fn seed(
        &self,
        role: &str,
        setup_id: &SetupId,
        dev: &[u8; DEVICE_ID_SIZE],
    ) -> Zeroizing<[u8; 48]> {
        let label = format!("RoundTable/P2MR/{role}/shrincs/v3");
        let okm = Zeroizing::new(hmac_sha512(
            self.bytes(),
            &[label.as_bytes(), &[0x00], setup_id, dev],
        ));
        let mut seed = Zeroizing::new([0u8; 48]);
        seed.copy_from_slice(&okm[..48]);
        seed
    }

    /// The member's static key for `device`, with the cache of its tree. Costs about 34.5 million
    /// SHA-256 compressions.
    pub fn static_key(&self, setup_id: &SetupId, device: &DeviceId) -> StaticKey {
        let seed = self.seed("static", setup_id, &device.0);
        let structure = Structure::from_bytes(STATIC_STRUCTURE).expect("valid structure");
        let (secret, public, cache) =
            shrincs::keygen_with_cache(&seed, structure, STATIC_CACHE_DEPTH, STATIC_CAPACITY)
                .expect("the static structure is within limits");
        StaticKey {
            device: *device,
            secret,
            key: P2mrKey::from_shrincs(public),
            cache,
        }
    }

    /// The member's identity key: provably stateless (its `sf_root` is zero).
    pub fn identity_key(&self, setup_id: &SetupId) -> IdentityKey {
        let seed = self.seed("identity", setup_id, &[0u8; DEVICE_ID_SIZE]);
        let (secret, public) = shrincs::keygen_stateless_only(&seed);
        IdentityKey {
            secret,
            key: P2mrKey::from_shrincs(public),
        }
    }
}

/// A 49-byte P2MR SHRINCS key: `0x01 ‖ pk_seed ‖ sl_root ‖ sf_root`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct P2mrKey([u8; KEY_SIZE]);

impl P2mrKey {
    fn from_shrincs(pk: PublicKey) -> Self {
        let mut bytes = [0u8; KEY_SIZE];
        bytes[0] = KEY_TYPE_SHRINCS;
        bytes[1..].copy_from_slice(pk.as_bytes());
        P2mrKey(bytes)
    }

    /// Parses a key received from another member: exactly 49 bytes starting with `0x01`. Role
    /// checks are [`P2mrKey::check_static`] and [`P2mrKey::check_identity`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; KEY_SIZE] = bytes.try_into().map_err(|_| Error::InvalidKey)?;
        if bytes[0] != KEY_TYPE_SHRINCS {
            return Err(Error::InvalidKey);
        }
        Ok(P2mrKey(bytes))
    }

    /// The serialized key.
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }

    /// The SHRINCS public key.
    pub fn shrincs(&self) -> PublicKey {
        PublicKey::from_slice(&self.0[1..]).expect("48 bytes")
    }

    /// Whether the key's stateful root is zero, so it can only sign statelessly.
    pub fn is_stateless_only(&self) -> bool {
        shrincs::is_stateless_only(&self.shrincs())
    }

    /// A static key must have a real stateful root.
    pub fn check_static(&self) -> Result<(), Error> {
        if self.is_stateless_only() {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }

    /// An identity key must have a zero stateful root.
    pub fn check_identity(&self) -> Result<(), Error> {
        if !self.is_stateless_only() {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

/// A static key: signs every spend, statefully while its state is verified.
pub struct StaticKey {
    device: DeviceId,
    secret: SecretKey,
    key: P2mrKey,
    cache: TreeCache,
}

impl StaticKey {
    /// The device id the key belongs to.
    pub fn device(&self) -> DeviceId {
        self.device
    }

    /// The public key.
    pub fn key(&self) -> P2mrKey {
        self.key
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }

    pub(crate) fn cache(&self) -> &TreeCache {
        &self.cache
    }

    /// The serialized tree cache, for storage between sessions.
    pub fn cache_bytes(&self) -> Vec<u8> {
        self.cache.to_bytes()
    }

    /// Rebuilds a static key from its account key and a stored cache, without regenerating the
    /// tree. Fails if the cache is not this key's.
    pub fn with_stored_cache(
        account: &AccountKey,
        setup_id: &SetupId,
        device: &DeviceId,
        cache_bytes: &[u8],
    ) -> Result<Self, Error> {
        let seed = account.seed("static", setup_id, &device.0);
        let pk_seed: [u8; 16] = seed[32..48].try_into().expect("16 bytes");
        let cache = TreeCache::from_bytes(cache_bytes, &pk_seed).ok_or(Error::CacheMismatch)?;
        // The secret key needs the stateless root, which costs one XMSS tree, not the whole
        // stateful tree: key generation with a depth-zero tree computes it, and the stateful root
        // then comes from the cache.
        let (shallow, _) = shrincs::keygen(&seed, Structure::unbalanced(0)).expect("valid");
        let mut bytes = shallow.to_bytes();
        bytes[64..66].copy_from_slice(&STATIC_STRUCTURE);
        bytes[66..82].copy_from_slice(&cache.root());
        let secret = SecretKey::from_bytes(bytes).expect("valid structure");
        if cache.tree_depth() != 16 {
            return Err(Error::CacheMismatch);
        }
        Ok(StaticKey {
            device: *device,
            key: P2mrKey::from_shrincs(secret.public_key()),
            secret,
            cache,
        })
    }
}

/// An identity key: signs device records, statelessly only.
pub struct IdentityKey {
    secret: SecretKey,
    key: P2mrKey,
}

impl IdentityKey {
    /// The public key.
    pub fn key(&self) -> P2mrKey {
        self.key
    }

    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }
}

/// Checks a table's keys (spec §1.4): each member's static and identity keys have their roles,
/// no key equals another member's, and no two keys are equal at all.
pub fn check_member_keys(members: &[(P2mrKey, P2mrKey)]) -> Result<(), Error> {
    let mut all: Vec<&P2mrKey> = Vec::with_capacity(members.len() * 2);
    for (static_key, identity_key) in members {
        static_key.check_static()?;
        identity_key.check_identity()?;
        all.push(static_key);
        all.push(identity_key);
    }
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != all.len() {
        return Err(Error::DuplicateKey);
    }
    Ok(())
}
