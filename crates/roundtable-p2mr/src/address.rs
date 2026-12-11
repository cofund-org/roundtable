//! Leaves, salts and addresses (spec §2).

use bitcoin::hashes::Hash;
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{Address, KnownHrp, Script, ScriptBuf, WitnessProgram, WitnessVersion};

use crate::hashes::{hkdf_sha256_32, hmac_sha256};
use crate::keys::{P2mrKey, SetupId, KEY_SIZE};
use crate::Error;

/// The post-quantum leaf version.
pub const LEAF_VERSION: u8 = 0xc2;
/// The control-block byte of a spend: the leaf version with the low bit set.
pub const CONTROL_BYTE: u8 = 0xc3;
/// The smallest and largest number of keys in a leaf.
pub const MAX_KEYS: usize = 16;

const OP_PUSH_49: u8 = 0x31;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKSIGADD: u8 = 0xba;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_1: u8 = 0x51;

/// Keychain: receive or change.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Keychain {
    /// Receive addresses, code 0.
    Receive,
    /// Change addresses, code 1.
    Change,
}

impl Keychain {
    /// The keychain's code.
    pub fn code(self) -> u8 {
        match self {
            Keychain::Receive => 0,
            Keychain::Change => 1,
        }
    }
}

/// An address's coordinates: keychain, lane (the owning member's seat) and position.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Coordinates {
    /// Receive or change.
    pub keychain: Keychain,
    /// The lane: the seat of the member that hands the address out.
    pub lane: u8,
    /// The position in the lane.
    pub position: u32,
}

/// The table's address secret (spec §2.1). Reveals every address but gives no power to spend:
/// handle it like an xpub.
#[derive(Clone, PartialEq, Eq)]
pub struct AddressSecret(pub(crate) [u8; 32]);

impl AddressSecret {
    /// `HKDF(salt = setup id, ikm = table root, info = "RoundTable/P2MR/address-secret/v3")`.
    pub fn derive(setup_id: &SetupId, table_root: &[u8; 32]) -> Self {
        AddressSecret(hkdf_sha256_32(
            setup_id,
            table_root,
            &[b"RoundTable/P2MR/address-secret/v3"],
        ))
    }

    /// Wraps a stored address secret, as from a watch-only export.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        AddressSecret(bytes)
    }

    /// The raw secret, for the watch-only export.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The salt of an address: its Merkle sibling.
    pub fn salt(&self, at: Coordinates) -> [u8; 32] {
        hmac_sha256(
            &self.0,
            &[
                b"RoundTable/P2MR/salt/v3",
                &[0x00, at.keychain.code(), at.lane],
                &at.position.to_be_bytes(),
            ],
        )
    }
}

impl core::fmt::Debug for AddressSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AddressSecret(..)")
    }
}

/// The main leaf: any `k` of the members' keys sign.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MultisigLeaf {
    threshold: u8,
    keys: Vec<P2mrKey>,
}

impl MultisigLeaf {
    /// A leaf over `keys`, sorted ascending. `threshold` is between 1 and the number of keys, at
    /// most 16 keys, and no key repeats.
    pub fn new(threshold: u8, mut keys: Vec<P2mrKey>) -> Result<Self, Error> {
        keys.sort();
        if keys.is_empty() || keys.len() > MAX_KEYS {
            return Err(Error::InvalidLeaf);
        }
        if threshold == 0 || usize::from(threshold) > keys.len() {
            return Err(Error::InvalidLeaf);
        }
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::DuplicateKey);
        }
        for key in &keys {
            key.check_static()?;
        }
        Ok(MultisigLeaf { threshold, keys })
    }

    /// The threshold k.
    pub fn threshold(&self) -> u8 {
        self.threshold
    }

    /// The keys, ascending.
    pub fn keys(&self) -> &[P2mrKey] {
        &self.keys
    }

    /// The leaf script: `<K1> CHECKSIG <K2> CHECKSIGADD … <Kn> CHECKSIGADD <k> NUMEQUAL`,
    /// `51n + 2` bytes.
    pub fn script(&self) -> ScriptBuf {
        let mut bytes = Vec::with_capacity(51 * self.keys.len() + 2);
        for (i, key) in self.keys.iter().enumerate() {
            bytes.push(OP_PUSH_49);
            bytes.extend_from_slice(key.as_bytes());
            bytes.push(if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD });
        }
        bytes.push(OP_1 - 1 + self.threshold);
        bytes.push(OP_NUMEQUAL);
        ScriptBuf::from_bytes(bytes)
    }

    /// Decodes a leaf script, accepting only the exact encoding [`MultisigLeaf::script`]
    /// produces.
    pub fn decode(script: &Script) -> Result<Self, Error> {
        let bytes = script.as_bytes();
        if bytes.len() < 53 || (bytes.len() - 2) % 51 != 0 {
            return Err(Error::InvalidLeaf);
        }
        let n = (bytes.len() - 2) / 51;
        let mut keys = Vec::with_capacity(n);
        for i in 0..n {
            let chunk = &bytes[i * 51..(i + 1) * 51];
            let op = if i == 0 { OP_CHECKSIG } else { OP_CHECKSIGADD };
            if chunk[0] != OP_PUSH_49 || chunk[50] != op {
                return Err(Error::InvalidLeaf);
            }
            keys.push(P2mrKey::from_slice(&chunk[1..1 + KEY_SIZE])?);
        }
        let k_op = bytes[bytes.len() - 2];
        if !(OP_1..=OP_1 + 15).contains(&k_op) || bytes[bytes.len() - 1] != OP_NUMEQUAL {
            return Err(Error::InvalidLeaf);
        }
        let leaf = MultisigLeaf::new(k_op - OP_1 + 1, keys)?;
        if leaf.script().as_bytes() != bytes {
            return Err(Error::InvalidLeaf);
        }
        Ok(leaf)
    }

    /// The leaf hash: `TapLeaf` over leaf version `0xc2`.
    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.script(), leaf_version())
    }
}

pub(crate) fn leaf_version() -> LeafVersion {
    LeafVersion::from_consensus(LEAF_VERSION).expect("0xc2 is a valid leaf version")
}

/// One address of the table: the main leaf and its salt.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct P2mrAddress {
    /// The main leaf.
    pub leaf: MultisigLeaf,
    /// The Merkle sibling.
    pub salt: [u8; 32],
}

impl P2mrAddress {
    /// The address at `at` for the leaf in force there.
    pub fn new(leaf: MultisigLeaf, secret: &AddressSecret, at: Coordinates) -> Self {
        P2mrAddress {
            salt: secret.salt(at),
            leaf,
        }
    }

    /// The Merkle root: `TapBranch` of the leaf hash and the salt, in sorted order.
    pub fn merkle_root(&self) -> [u8; 32] {
        let leaf = TapNodeHash::from(self.leaf.leaf_hash());
        let salt = TapNodeHash::from_byte_array(self.salt);
        TapNodeHash::from_node_hashes(leaf, salt).to_byte_array()
    }

    /// `OP_2 <root>`.
    pub fn script_pubkey(&self) -> ScriptBuf {
        let mut bytes = Vec::with_capacity(34);
        bytes.push(0x52);
        bytes.push(0x20);
        bytes.extend_from_slice(&self.merkle_root());
        ScriptBuf::from_bytes(bytes)
    }

    /// The bech32m address, `tb1z…` on test networks.
    pub fn address(&self, hrp: KnownHrp) -> Address {
        let program = WitnessProgram::new(WitnessVersion::V2, &self.merkle_root())
            .expect("a 32-byte witness v2 program");
        Address::from_witness_program(program, hrp)
    }

    /// The control block of a spend: `0xc3 ‖ salt`.
    pub fn control_block(&self) -> [u8; 33] {
        let mut out = [0u8; 33];
        out[0] = CONTROL_BYTE;
        out[1..].copy_from_slice(&self.salt);
        out
    }
}
