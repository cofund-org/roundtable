//! Reusable decoding of immutable public offers, never nonce eligibility.
use super::{Index, MAX_OBLIGATIONS, MAX_WINDOWS};
use crate::motion::{tally_codec::Error, tally_nonce::Offer};
use std::collections::BTreeSet;

struct Entry {
    bytes: Vec<u8>,
    height: u32,
}

/// Per-opening public parse results. No serialized state or signing authority.
///
/// The caller must supply its current, protected journal index on every call.
/// Retirement and absence are read anew; only an exact previously verified
/// offer can reuse its creation height. This does not validate the journal,
/// policy, chain observation, allocation, consent, or eligibility to sign.
/// At most MAX_WINDOWS offers of MAX_OFFER_BYTES each are retained.
#[derive(Default)]
pub struct CreationHeightCache {
    entries: Vec<Entry>,
}
impl CreationHeightCache {
    pub fn heights(&mut self, current: &Index) -> Result<BTreeSet<u32>, Error> {
        let result = self.current_heights(current);
        if result.is_err() {
            // Never retain a partial result or turn a failed decode into a hit.
            self.entries.clear();
        }
        result
    }

    fn current_heights(&mut self, current: &Index) -> Result<BTreeSet<u32>, Error> {
        if current.windows.len() > MAX_OBLIGATIONS
            || current.windows.values().filter(|w| !w.retired).count() > MAX_WINDOWS
        {
            return Err(Error::Bounds);
        }
        // Evict before decoding replacements: even during a complete change,
        // retained offer bytes cannot exceed the active-window bound.
        self.entries.retain(|entry| {
            current
                .windows
                .values()
                .any(|w| !w.retired && w.offer == entry.bytes)
        });
        let mut heights = BTreeSet::new();
        for window in current.windows.values().filter(|w| !w.retired) {
            let height = if let Some(entry) = self.entries.iter().find(|e| e.bytes == window.offer)
            {
                entry.height
            } else {
                let height = Offer::decode(&window.offer)?.header.created_height;
                self.entries.push(Entry {
                    bytes: window.offer.clone(),
                    height,
                });
                height
            };
            heights.insert(height);
        }
        Ok(heights)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        motion::{
            nonce_window::Scheme,
            tally_codec::tagged,
            tally_nonce::{Header, MAX_OFFER_BYTES},
        },
        store::tally_supply::Window,
    };
    use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};

    // Disposable signed PUBLIC offers only; these fixtures grant no journal or
    // allocation authority and are never used for threshold signing.
    fn offer(scheme: Scheme) -> Offer {
        let secp = Secp256k1::new();
        let owner = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
        let pairs = (0..32u8)
            .map(|i| {
                let mut pair = [0; 66];
                for (chunk, n) in pair.chunks_mut(33).zip([10 + i, 100 + i]) {
                    chunk.copy_from_slice(
                        &PublicKey::from_secret_key(
                            &secp,
                            &SecretKey::from_slice(&[n; 32]).unwrap(),
                        )
                        .serialize(),
                    );
                }
                pair
            })
            .collect();
        Offer {
            header: Header {
                scheme,
                owner: 1,
                proposer: 0,
                count: 32,
                network: [1; 32],
                wallet: [2; 32],
                configuration: [3; 32],
                owner_seal: owner.x_only_public_key().0.serialize(),
                publisher: owner.x_only_public_key().0.serialize(),
                history: [4; 32],
                domain: [5; 32],
                policy: [6; 32],
                salt: [7; 32],
                generation: 1,
                anchor: 3601,
                created_height: 150,
                created_block: [8; 32],
                expires_height: 726,
            },
            pairs,
            tags: (1..=32).map(|n| [n; 32]).collect(),
            signature: [0; 64],
        }
    }
    fn signed(mut offer: Offer) -> Window {
        let secp = Secp256k1::new();
        let owner = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
        let digest = tagged(b"Roundtable/Tally/v2/offer", &offer.unsigned().unwrap());
        offer.signature = secp
            .sign_schnorr_no_aux_rand(&Message::from_digest(digest), &owner)
            .serialize();
        Window {
            offer: offer.encode().unwrap(),
            allocation: [1; 16],
            installation: [2; 32],
            runtime: [3; 32],
            activated: None,
            retired: false,
            activation: None,
            notified: false,
        }
    }
    fn oracle(current: &Index) -> Result<BTreeSet<u32>, Error> {
        current
            .windows
            .values()
            .filter(|w| !w.retired)
            .map(|w| w.decoded().map(|o| o.header.created_height))
            .collect()
    }
    fn schemes() -> Vec<Scheme> {
        #[cfg(feature = "experimental-frost")]
        {
            vec![Scheme::Musig2, Scheme::Frost]
        }
        #[cfg(not(feature = "experimental-frost"))]
        {
            vec![Scheme::Musig2]
        }
    }

    #[test]
    fn own_heights_current_retirement_removal_and_replacement() {
        for scheme in schemes() {
            let offer = offer(scheme);
            let window = signed(offer.clone());
            let mut index = Index::default();
            index.windows.insert([1; 32], window.clone());
            let mut cache = CreationHeightCache::default();
            for _ in 0..3 {
                assert_eq!(cache.heights(&index), oracle(&index));
            }
            assert_eq!(cache.entries.len(), 1);
            // An unchanged header under changed public bytes must miss.
            let mut replacement = offer.clone();
            replacement.tags[0] = [99; 32];
            index.windows.insert([1; 32], signed(replacement));
            assert_eq!(cache.heights(&index), oracle(&index));
            assert_eq!(cache.entries[0].bytes, index.windows[&[1; 32]].offer);
            let mut replacement = offer;
            replacement.header.created_height = 151;
            index.windows.insert([1; 32], signed(replacement));
            assert_eq!(cache.heights(&index), Ok(BTreeSet::from([151])));
            index.windows.get_mut(&[1; 32]).unwrap().retired = true;
            assert_eq!(cache.heights(&index), Ok(BTreeSet::new()));
            assert!(cache.entries.is_empty());
            index.windows.insert([1; 32], window);
            assert_eq!(cache.heights(&index), Ok(BTreeSet::from([150])));
            index.windows.clear();
            assert_eq!(cache.heights(&index), Ok(BTreeSet::new()));
            assert!(cache.entries.is_empty());
        }
    }

    #[test]
    fn own_heights_warm_cache_never_masks_corrupt_offer() {
        for scheme in schemes() {
            let window = signed(offer(scheme));
            let mut bad = Vec::new();
            let mut version = window.offer.clone();
            version[0] ^= 1;
            bad.push(version);
            let mut signature = window.offer.clone();
            *signature.last_mut().unwrap() ^= 1;
            bad.push(signature);
            let mut pair = window.offer.clone();
            pair[2 + crate::motion::tally_nonce::HEADER_BYTES] = 0;
            bad.push(pair);
            bad.push(window.offer[..window.offer.len() - 1].to_vec());
            let mut trailing = window.offer.clone();
            trailing.push(0);
            bad.push(trailing);
            bad.push(vec![0; MAX_OFFER_BYTES + 1]);
            for bytes in bad {
                let mut index = Index::default();
                index.windows.insert([1; 32], window.clone());
                let mut cache = CreationHeightCache::default();
                assert_eq!(cache.heights(&index), oracle(&index));
                index.windows.get_mut(&[1; 32]).unwrap().offer = bytes;
                let expected = oracle(&index);
                assert!(expected.is_err());
                assert_eq!(cache.heights(&index), expected);
                assert!(cache.entries.is_empty());
                index.windows.insert([1; 32], window.clone());
                assert_eq!(cache.heights(&index), oracle(&index));
            }
        }
    }

    #[test]
    fn own_heights_full_bound_is_pruned_and_excess_shape_refuses() {
        for scheme in schemes() {
            let original = offer(scheme);
            let mut index = Index::default();
            for n in 0..MAX_WINDOWS {
                let mut next = original.clone();
                next.header.generation = n as u64 + 1;
                next.header.created_height += n as u32;
                index.windows.insert([n as u8; 32], signed(next));
            }
            let mut cache = CreationHeightCache::default();
            assert_eq!(cache.heights(&index), oracle(&index));
            assert_eq!(cache.entries.len(), MAX_WINDOWS);
            assert_eq!(
                cache.entries.iter().map(|e| e.bytes.len()).sum::<usize>(),
                MAX_WINDOWS * MAX_OFFER_BYTES
            );
            assert_eq!(cache.heights(&index), oracle(&index));
            let mut oversized = index.clone();
            oversized
                .windows
                .insert([200; 32], signed(original.clone()));
            assert_eq!(cache.heights(&oversized), Err(Error::Bounds));
            assert!(cache.entries.is_empty());
            assert_eq!(cache.heights(&index), oracle(&index));
            for w in index.windows.values_mut() {
                w.retired = true;
            }
            index.windows.insert([200; 32], signed(original));
            assert_eq!(cache.heights(&index), Ok(BTreeSet::from([150])));
            assert_eq!(cache.entries.len(), 1);
            let retired = index.windows[&[0; 32]].clone();
            for n in MAX_WINDOWS..MAX_OBLIGATIONS {
                index.windows.insert([n as u8; 32], retired.clone());
            }
            assert_eq!(index.windows.len(), MAX_OBLIGATIONS + 1);
            assert_eq!(cache.heights(&index), Err(Error::Bounds));
            assert!(cache.entries.is_empty());
            index.windows.remove(&[0; 32]);
            assert_eq!(cache.heights(&index), oracle(&index));
            let mut reopened = CreationHeightCache::default();
            assert!(reopened.entries.is_empty());
            assert_eq!(reopened.heights(&index), oracle(&index));
        }
    }
}
