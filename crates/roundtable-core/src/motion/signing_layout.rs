//! Canonical group/input-to-nonce layout, before any signing side effect.
//!
//! This checks the whole object, not independently accepted semantic parts.
//! Owner proof and proposer-partial verification are separate mandatory gates.
use super::nonce_window::Descriptor;
use super::nonce_window::{Id, Scheme, Scope, WindowId};
use bitcoin::secp256k1::XOnlyPublicKey;
use std::collections::{BTreeMap, BTreeSet};

/// Maximum public nonce windows attributed to one co-signer in a signed layout.
pub const MAX_WINDOWS_PER_OWNER: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Profile,
    Groups,
    Inputs,
    Nonce,
    Capacity,
}

/// Independently held payment/table facts, never populated from wire claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Profile {
    pub wallet: Id,
    pub configuration: Id,
    pub owners: Vec<Id>,
    pub scheme: Scheme,
    pub threshold: u8,
    pub proposer: u8,
    pub inputs: u8,
}

impl Profile {
    pub fn groups(&self) -> Result<Vec<u32>, Error> {
        let n = self.owners.len();
        if self.wallet == [0; 32]
            || self.configuration == [0; 32]
            || !(1..=32).contains(&self.inputs)
            || usize::from(self.proposer) >= n
        {
            return Err(Error::Profile);
        }
        let groups = match self.scheme {
            Scheme::Musig2 if (2..=20).contains(&n) && usize::from(self.threshold) == n => {
                Ok(vec![(1u32 << n) - 1])
            }
            Scheme::Frost if matches!((self.threshold, n), (2, 2) | (2, 3) | (3, 5)) => Ok((0u32
                ..1 << n)
                .filter(|mask| {
                    mask.count_ones() == u32::from(self.threshold)
                        && mask & (1 << self.proposer) != 0
                })
                .collect()),
            _ => Err(Error::Profile),
        }?;
        if self
            .owners
            .iter()
            .any(|key| XOnlyPublicKey::from_slice(key).is_err())
            || self.owners.iter().collect::<BTreeSet<_>>().len() != n
        {
            return Err(Error::Profile);
        }
        Ok(groups)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceRef {
    pub offer: u8,
    pub index: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub mask: u32,
    /// Implicit input order, then ascending group seats except the proposer.
    /// Exact vector lengths prevent overlapping or missing input ranges.
    pub inputs: Vec<Vec<NonceRef>>,
}

/// Public resource reference for a plan; never a native allocation receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Window {
    pub scope: Scope,
    pub id: WindowId,
    pub count: u8,
}
impl Window {
    fn valid(&self) -> bool {
        self.scope.valid() && (1..=32).contains(&self.count)
    }
    fn id(&self) -> WindowId {
        self.id
    }
}
impl TryFrom<&Descriptor> for Window {
    type Error = Error;
    fn try_from(d: &Descriptor) -> Result<Self, Error> {
        if !d.valid() {
            return Err(Error::Nonce);
        }
        Ok(Self {
            scope: d.scope.clone(),
            id: d.id(),
            count: d.count,
        })
    }
}

pub type Claims = BTreeMap<u8, BTreeMap<WindowId, u32>>;

/// Compute each owner's exact consumed masks from a complete layout. Receiving
/// fragments never invokes this on a partial group or a partial input vector.
/// The result alone is not an authorization: every offer must authenticate and
/// every session must bind the locally resolved payment before any host claim.
pub fn claims(profile: &Profile, groups: &[Group], offers: &[Descriptor]) -> Result<Claims, Error> {
    let windows = offers
        .iter()
        .map(Window::try_from)
        .collect::<Result<Vec<_>, _>>()?;
    claims_windows(profile, groups, &windows)
}
pub fn claims_windows(
    profile: &Profile,
    groups: &[Group],
    offers: &[Window],
) -> Result<Claims, Error> {
    let allowed = profile.groups()?;
    // At most four windows per non-proposer: 128 preprocessed pairs covers the
    // largest 3-of-5 approval (96 pairs) plus bounded allocation fragmentation.
    // The encoded-object byte cap is an additional, independent admission gate.
    if offers.len() > MAX_WINDOWS_PER_OWNER * (profile.owners.len() - 1) {
        return Err(Error::Capacity);
    }
    if groups.is_empty()
        || groups.len() > allowed.len()
        || groups.windows(2).any(|w| w[0].mask >= w[1].mask)
        || groups.iter().any(|g| !allowed.contains(&g.mask))
    {
        return Err(Error::Groups);
    }
    let mut ids = BTreeSet::new();
    let mut per_owner = BTreeMap::<Id, usize>::new();
    for offer in offers {
        if !offer.valid() || !ids.insert(offer.id()) {
            return Err(Error::Nonce);
        }
        let count = per_owner.entry(offer.scope.owner).or_default();
        *count += 1;
        if *count > MAX_WINDOWS_PER_OWNER {
            return Err(Error::Capacity);
        }
    }
    let mut used_offers = BTreeSet::new();
    let mut out = Claims::new();
    for group in groups {
        if group.inputs.len() != usize::from(profile.inputs) {
            return Err(Error::Inputs);
        }
        let seats = (0..profile.owners.len() as u8)
            .filter(|seat| *seat != profile.proposer && group.mask & (1 << seat) != 0)
            .collect::<Vec<_>>();
        for input in &group.inputs {
            if input.len() != seats.len() {
                return Err(Error::Nonce);
            }
            for (&seat, nonce) in seats.iter().zip(input) {
                let offer = offers.get(usize::from(nonce.offer)).ok_or(Error::Nonce)?;
                if offer.scope.wallet != profile.wallet
                    || offer.scope.configuration != profile.configuration
                    || offer.scope.owner != profile.owners[usize::from(seat)]
                    || offer.scope.proposer != profile.proposer
                    || offer.scope.scheme != profile.scheme
                    || nonce.index >= offer.count
                {
                    return Err(Error::Nonce);
                }
                let bit = 1u32 << nonce.index;
                let mask = out.entry(seat).or_default().entry(offer.id()).or_default();
                if *mask & bit != 0 {
                    return Err(Error::Nonce);
                }
                *mask |= bit;
                used_offers.insert(nonce.offer);
            }
        }
    }
    if used_offers.len() != offers.len() {
        return Err(Error::Nonce);
    }
    Ok(out)
}

/// The scope each offer must carry, from local facts alone: the owner is the
/// profile's key for the seat whose layout slots name the offer. An offer that
/// no slot names, or that two seats name, has none.
pub fn scopes(profile: &Profile, groups: &[Group], offers: usize) -> Result<Vec<Scope>, Error> {
    profile.groups()?;
    let mut seats = vec![None; offers];
    for group in groups {
        let members = (0..profile.owners.len() as u8)
            .filter(|seat| *seat != profile.proposer && group.mask & (1 << seat) != 0)
            .collect::<Vec<_>>();
        for input in &group.inputs {
            for (&seat, nonce) in members.iter().zip(input) {
                let slot = seats
                    .get_mut(usize::from(nonce.offer))
                    .ok_or(Error::Nonce)?;
                if *slot.get_or_insert(seat) != seat {
                    return Err(Error::Nonce);
                }
            }
        }
    }
    seats
        .into_iter()
        .map(|seat| {
            seat.map(|seat| Scope {
                wallet: profile.wallet,
                configuration: profile.configuration,
                owner: profile.owners[usize::from(seat)],
                proposer: profile.proposer,
                scheme: profile.scheme,
            })
            .ok_or(Error::Nonce)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::nonce_window::Scope;
    use super::*;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn fixture(
        n: u8,
        t: u8,
        proposer: u8,
        inputs: u8,
        scheme: Scheme,
    ) -> (Profile, Vec<Group>, Vec<Descriptor>) {
        let secp = Secp256k1::new();
        let owners = (1..=n)
            .map(|i| {
                SecretKey::from_slice(&[i; 32])
                    .unwrap()
                    .x_only_public_key(&secp)
                    .0
                    .serialize()
            })
            .collect();
        let profile = Profile {
            wallet: [1; 32],
            configuration: [2; 32],
            owners,
            scheme,
            threshold: t,
            proposer,
            inputs,
        };
        let mut offers = Vec::new();
        let mut current = BTreeMap::<u8, (u8, u8)>::new();
        let mut groups = Vec::new();
        for mask in profile.groups().unwrap() {
            let mut rows = Vec::new();
            for _ in 0..inputs {
                let mut row = Vec::new();
                for seat in 0..n {
                    if seat == proposer || mask & (1 << seat) == 0 {
                        continue;
                    }
                    if current.get(&seat).is_none_or(|(_, used)| *used == 32) {
                        let index = offers.len() as u8;
                        offers.push(Descriptor {
                            scope: Scope {
                                wallet: profile.wallet,
                                configuration: profile.configuration,
                                owner: profile.owners[usize::from(seat)],
                                proposer,
                                scheme,
                            },
                            installation: [seat + 10; 32],
                            generation: u64::from(index) + 1,
                            salt: [9; 32],
                            count: 32,
                        });
                        current.insert(seat, (index, 0));
                    }
                    let (offer, used) = current.get_mut(&seat).unwrap();
                    row.push(NonceRef {
                        offer: *offer,
                        index: *used,
                    });
                    *used += 1;
                }
                rows.push(row);
            }
            groups.push(Group { mask, inputs: rows });
        }
        (profile, groups, offers)
    }

    #[test]
    fn every_supported_approving_subset_has_its_proposer_group() {
        for (n, t) in [(2, 2), (3, 2), (5, 3)] {
            for proposer in 0..n {
                let (profile, groups, offers) = fixture(n, t, proposer, 32, Scheme::Frost);
                let uses = claims(&profile, &groups, &offers).unwrap();
                for subset in 0u32..1 << n {
                    if subset.count_ones() >= u32::from(t) && subset & (1 << proposer) != 0 {
                        assert!(groups.iter().any(|g| g.mask & subset == g.mask));
                    }
                }
                let expected = if n == 5 { 96 } else { 32 };
                for seat in 0..n {
                    if seat != proposer {
                        assert_eq!(
                            uses[&seat]
                                .values()
                                .map(|mask| mask.count_ones())
                                .sum::<u32>(),
                            expected
                        );
                    }
                }
            }
        }
        for n in [2, 3, 5, 20] {
            for proposer in 0..n {
                let (profile, groups, offers) = fixture(n, n, proposer, 32, Scheme::Musig2);
                assert_eq!(groups.len(), 1);
                assert_eq!(
                    claims(&profile, &groups, &offers).unwrap().len(),
                    usize::from(n - 1)
                );
            }
        }
    }

    #[test]
    fn duplicating_a_slot_or_a_group_cannot_reuse_a_nonce() {
        let (profile, groups, offers) = fixture(5, 3, 0, 2, Scheme::Frost);
        let mut overlap = groups.clone();
        overlap[0].inputs[1][0] = overlap[0].inputs[0][0];
        assert_eq!(claims(&profile, &overlap, &offers), Err(Error::Nonce));
        let mut across = groups.clone();
        // Groups 0 and 1 both contain seat 1, at the first non-proposer slot.
        across[1].inputs[0][0] = across[0].inputs[0][0];
        assert_eq!(claims(&profile, &across, &offers), Err(Error::Nonce));
        let mut duplicate = groups.clone();
        duplicate[1] = duplicate[0].clone();
        assert_eq!(claims(&profile, &duplicate, &offers), Err(Error::Groups));
        let mut missing = groups;
        missing[0].inputs.pop();
        assert_eq!(claims(&profile, &missing, &offers), Err(Error::Inputs));
    }

    #[test]
    fn scope_substitution_and_unused_offers_are_refused() {
        let (profile, groups, offers) = fixture(3, 2, 0, 1, Scheme::Frost);
        for field in 0..5 {
            let mut bad = offers.clone();
            match field {
                0 => bad[0].scope.wallet[0] ^= 1,
                1 => bad[0].scope.configuration[0] ^= 1,
                2 => bad[0].scope.owner = profile.owners[0],
                3 => bad[0].scope.proposer = 1,
                _ => bad[0].scope.scheme = Scheme::Musig2,
            }
            assert_eq!(claims(&profile, &groups, &bad), Err(Error::Nonce));
        }
        let mut extra = offers.clone();
        extra.push(Descriptor {
            generation: 100,
            ..offers[0].clone()
        });
        assert_eq!(claims(&profile, &groups, &extra), Err(Error::Nonce));
        let mut bad = groups;
        bad[0].inputs[0][0].index = 32;
        assert_eq!(claims(&profile, &bad, &offers), Err(Error::Nonce));
    }

    #[test]
    fn capacity_and_groups_are_checked_before_allocating_from_peer_counts() {
        let (mut profile, groups, offers) = fixture(3, 2, 0, 1, Scheme::Frost);
        profile.proposer = u8::MAX;
        assert_eq!(claims(&profile, &groups, &offers), Err(Error::Profile));
        profile.proposer = 0;
        profile.inputs = 0;
        assert_eq!(claims(&profile, &groups, &offers), Err(Error::Profile));
        profile.inputs = 1;
        let mut wrong = groups.clone();
        wrong[0].mask = 6;
        assert_eq!(claims(&profile, &wrong, &offers), Err(Error::Groups));
        assert_eq!(
            claims(&profile, &groups, &vec![offers[0].clone(); 9]),
            Err(Error::Capacity)
        );
        profile.owners[1] = profile.owners[0];
        assert_eq!(
            claims(&profile, &groups, &offers),
            Err(Error::Profile),
            "a nonce owner cannot count as two independently authenticated seats"
        );
    }

    /// One owner may name at most four windows in a layout. Four are
    /// accepted. A fifth is refused as a capacity error, even though the
    /// layout uses every window and the total offer count is within its own
    /// limit.
    #[test]
    fn a_fifth_window_from_one_owner_is_refused() {
        let (profile, groups, offers) = fixture(3, 2, 0, 5, Scheme::Frost);
        // Group 0 is mask 3: seat 1 is its only other signer. Move inputs
        // 1.. of that group onto new windows of seat 1, one window each.
        let spread = |windows: u8| {
            let mut groups = groups.clone();
            let mut offers = offers.clone();
            for input in 1..windows {
                groups[0].inputs[usize::from(input)][0] = NonceRef {
                    offer: offers.len() as u8,
                    index: 0,
                };
                let extra = Descriptor {
                    generation: 100 + u64::from(input),
                    ..offers[0].clone()
                };
                offers.push(extra);
            }
            (groups, offers)
        };
        let (four, four_offers) = spread(4);
        let allowed = claims(&profile, &four, &four_offers).unwrap();
        assert_eq!(
            allowed[&1].len(),
            4,
            "four windows from one owner are accepted"
        );
        let (five, five_offers) = spread(5);
        assert!(
            five_offers.len() <= 4 * (profile.owners.len() - 1),
            "the total offer limit is not what refuses it"
        );
        assert_eq!(claims(&profile, &five, &five_offers), Err(Error::Capacity));
    }

    /// Only FROST 2-of-2, 2-of-3 and 3-of-5, and n-of-n MuSig2 with 2 to 20
    /// members, have signing layouts. Every other threshold profile is
    /// refused.
    #[test]
    fn unsupported_threshold_profiles_are_refused() {
        let secp = Secp256k1::new();
        let profile = |scheme: Scheme, n: u8, threshold: u8| Profile {
            wallet: [1; 32],
            configuration: [2; 32],
            owners: (1..=n)
                .map(|i| {
                    SecretKey::from_slice(&[i; 32])
                        .unwrap()
                        .x_only_public_key(&secp)
                        .0
                        .serialize()
                })
                .collect(),
            scheme,
            threshold,
            proposer: 0,
            inputs: 1,
        };
        for (n, t) in [(2, 2), (3, 2), (5, 3)] {
            assert!(
                profile(Scheme::Frost, n, t).groups().is_ok(),
                "FROST {t}-of-{n} is supported"
            );
        }
        for n in [2, 3, 5, 20] {
            assert!(
                profile(Scheme::Musig2, n, n).groups().is_ok(),
                "MuSig2 {n}-of-{n} is supported"
            );
        }
        for (n, t) in [
            (2, 1),
            (3, 1),
            (3, 3),
            (4, 2),
            (4, 3),
            (4, 4),
            (5, 2),
            (5, 4),
            (5, 5),
            (6, 3),
            (7, 4),
        ] {
            assert_eq!(
                profile(Scheme::Frost, n, t).groups(),
                Err(Error::Profile),
                "FROST {t}-of-{n} is refused"
            );
        }
        for (n, t) in [(1, 1), (2, 1), (3, 2), (5, 3), (20, 19), (21, 21)] {
            assert_eq!(
                profile(Scheme::Musig2, n, t).groups(),
                Err(Error::Profile),
                "MuSig2 {t}-of-{n} is refused"
            );
        }
    }
}
