//! Public scope of a fixed, independently consumable nonce window.
//!
//! This scope belongs to the proposer-fixed protocol. It is not an old stream
//! counter: each entry has its own durable consumed bit. The owner is the seal
//! key, never the outer relay publisher or a peer-supplied seat identifier.
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Message, XOnlyPublicKey};
use serde::{Deserialize, Serialize};

pub type Id = [u8; 32];
pub type WindowId = [u8; 16];
pub const MAX_NONCES: u8 = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Scheme {
    Musig2,
    Frost,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub wallet: Id,
    pub configuration: Id,
    pub owner: Id,
    /// The sole member allowed to allocate these pairs. FROST groups are fixed
    /// later by the proposal; disjoint consumed bits isolate their nonce use.
    pub proposer: u8,
    pub scheme: Scheme,
}

impl Scope {
    pub fn valid(&self) -> bool {
        self.wallet != [0; 32]
            && self.configuration != [0; 32]
            && XOnlyPublicKey::from_slice(&self.owner).is_ok()
            && match self.scheme {
                Scheme::Musig2 => self.proposer < 20,
                Scheme::Frost => self.proposer < 5,
            }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub scope: Scope,
    /// Public domain-separated identity of this operating history.
    pub installation: Id,
    /// Host-kept allocation number. It is not a priority or a peer quota.
    pub generation: u64,
    pub salt: Id,
    pub count: u8,
}

impl Descriptor {
    pub fn valid(&self) -> bool {
        self.scope.valid()
            && self.installation != [0; 32]
            && self.generation != 0
            && self.salt != [0; 32]
            && (1..=MAX_NONCES).contains(&self.count)
    }

    /// The full scope commitment authenticates offers and seeds derivation.
    /// The 128-bit handle alone never substitutes for this binding.
    pub fn commitment(&self) -> Id {
        let mut bytes = Vec::with_capacity(207);
        bytes.extend(self.scope.wallet);
        bytes.extend(self.scope.configuration);
        bytes.extend(self.scope.owner);
        bytes.push(self.scope.proposer);
        bytes.push(match self.scope.scheme {
            Scheme::Musig2 => 1,
            Scheme::Frost => 2,
        });
        bytes.extend(self.installation);
        bytes.extend(self.generation.to_be_bytes());
        bytes.extend(self.salt);
        bytes.push(self.count);
        digest(b"scope", &bytes)
    }

    pub fn id(&self) -> WindowId {
        self.commitment()[..16].try_into().expect("digest prefix")
    }

    pub fn full_mask(&self) -> u32 {
        // Callers validate the descriptor before interpreting its mask.
        match self.count {
            1..=31 => (1u32 << self.count) - 1,
            32 => u32::MAX,
            _ => 0,
        }
    }
}

pub fn digest(domain: &[u8], bytes: &[u8]) -> Id {
    let mut tag = b"Roundtable/NonceWindow/v1/".to_vec();
    tag.extend(domain);
    let tag = sha256::Hash::hash(&tag).to_byte_array();
    let mut preimage = tag.to_vec();
    preimage.extend(tag);
    preimage.extend(bytes);
    sha256::Hash::hash(&preimage).to_byte_array()
}

pub fn installation(history: Id, host_binding: Id) -> Id {
    let mut input = history.to_vec();
    input.extend(host_binding);
    digest(b"host-installation", &input)
}

/// Portable owner evidence. It authenticates these public pairs but makes no
/// assertion that they are still available on the owner's device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Offer {
    pub descriptor: Descriptor,
    pub nonces: Vec<[u8; 66]>,
    pub signature: [u8; 64],
}

impl Offer {
    /// Stable content identity, excluding signature randomness and carriers.
    /// Includes every nonce, so an equivocated offer cannot change a pinned
    /// signing plan even if the descriptor/window handle stays the same.
    pub fn commitment(&self) -> Option<Id> {
        if !self.descriptor.valid() || self.nonces.len() != usize::from(self.descriptor.count) {
            return None;
        }
        let mut bytes = self.descriptor.commitment().to_vec();
        for nonce in &self.nonces {
            bytes.extend(nonce);
        }
        Some(digest(b"offer", &bytes))
    }

    /// `expected` must come from the local roster and formed configuration.
    pub fn verify(&self, expected: &Scope) -> bool {
        if self.descriptor.scope != *expected {
            return false;
        }
        let Some(commitment) = self.commitment() else {
            return false;
        };
        let mut distinct = std::collections::BTreeSet::new();
        if self
            .nonces
            .iter()
            .any(|n| !distinct.insert(n) || crate::spend_verification::script::musig2::parse_pubnonce(n).is_err())
        {
            return false;
        }
        let Ok(owner) = XOnlyPublicKey::from_slice(&expected.owner) else {
            return false;
        };
        let Ok(signature) = schnorr::Signature::from_slice(&self.signature) else {
            return false;
        };
        crate::crypto::verifier()
            .verify_schnorr(&signature, &Message::from_digest(commitment), &owner)
            .is_ok()
    }
}

#[cfg(test)]
include!("nonce_window_fixture.rs");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_identity_binds_every_scope_and_allocation_field() {
        let original = fixture();
        assert!(original.valid());
        for field in 0..9 {
            let mut changed = original.clone();
            match field {
                0 => changed.scope.wallet[0] ^= 1,
                1 => changed.scope.configuration[0] ^= 1,
                2 => changed.scope.owner[0] ^= 1,
                3 => changed.scope.proposer = 1,
                4 => changed.scope.scheme = Scheme::Musig2,
                5 => changed.installation[0] ^= 1,
                6 => changed.generation += 1,
                7 => changed.salt[0] ^= 1,
                _ => changed.count -= 1,
            }
            assert_ne!(changed.commitment(), original.commitment());
            assert_ne!(changed.id(), original.id());
        }
        let mut next = original.clone();
        next.generation += 1;
        assert_ne!(
            next.id(),
            original.id(),
            "even when the random salt repeats"
        );
    }

    #[test]
    fn scope_shape_and_window_count_are_bounded() {
        for count in 0..=33 {
            let mut d = fixture();
            d.count = count;
            assert_eq!(d.valid(), (1..=32).contains(&count));
        }
        let mut d = fixture();
        d.scope.proposer = 31;
        assert!(!d.valid(), "proposer must belong to the supported roster");
        d.scope.scheme = Scheme::Musig2;
        d.scope.proposer = 19;
        assert!(d.valid());
        assert_eq!(d.full_mask(), u32::MAX);
    }

    #[test]
    fn owner_proof_binds_full_window_and_ignores_only_signature_randomness() {
        use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
        let secp = Secp256k1::new();
        let owner = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
        let nonces = (0..32u8)
            .map(|i| {
                let first = PublicKey::from_secret_key(
                    &secp,
                    &SecretKey::from_slice(&[10 + i; 32]).unwrap(),
                )
                .serialize();
                let second = PublicKey::from_secret_key(
                    &secp,
                    &SecretKey::from_slice(&[100 + i; 32]).unwrap(),
                )
                .serialize();
                let mut nonce = [0; 66];
                nonce[..33].copy_from_slice(&first);
                nonce[33..].copy_from_slice(&second);
                nonce
            })
            .collect();
        let mut offer = Offer {
            descriptor: fixture(),
            nonces,
            signature: [0; 64],
        };
        let content = offer.commitment().unwrap();
        offer.signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(content), &owner)
            .serialize();
        assert!(offer.verify(&offer.descriptor.scope));
        let mut changed = offer.clone();
        changed.signature = secp
            .sign_schnorr_with_aux_rand(&Message::from_digest(content), &owner, &[42; 32])
            .serialize();
        assert_ne!(changed.signature, offer.signature);
        assert_eq!(changed.commitment(), offer.commitment());
        assert!(changed.verify(&offer.descriptor.scope));
        changed.descriptor.generation += 1;
        assert!(!changed.verify(&offer.descriptor.scope));
        let mut changed = offer.clone();
        changed.nonces[0][0] = 0;
        assert_ne!(changed.commitment(), offer.commitment());
        assert!(!changed.verify(&offer.descriptor.scope));
        let mut changed = offer.clone();
        changed.nonces.pop();
        assert_eq!(changed.commitment(), None);
        assert!(!changed.verify(&offer.descriptor.scope));
        let mut expected = offer.descriptor.scope.clone();
        expected.proposer = 1;
        assert!(!offer.verify(&expected));
        let mut duplicated = offer.clone();
        duplicated.nonces[1] = duplicated.nonces[0];
        duplicated.signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(duplicated.commitment().unwrap()),
                &owner,
            )
            .serialize();
        assert!(
            !duplicated.verify(&offer.descriptor.scope),
            "authenticating repeated public pairs does not make nonce reuse valid"
        );
    }
}
