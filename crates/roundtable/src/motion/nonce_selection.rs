//! Local allocation of independently authenticated public offers. Preferences
//! here never decide whether another proposer's immutable manifest is valid.
use super::{
    nonce_window::Offer,
    sign_protocol::ManifestOffer,
    signing_layout::{Error, Group, NonceRef, Profile, MAX_WINDOWS_PER_OWNER},
};
use std::collections::{BTreeMap, BTreeSet};
pub(crate) struct Selection {
    pub offers: Vec<Offer>,
    pub groups: Vec<Group>,
}

pub(crate) fn select(
    profile: &Profile,
    held: &[(u8, Offer, u32)],
) -> Result<Option<Selection>, Error> {
    profile.groups()?;
    if held.len() > MAX_WINDOWS_PER_OWNER * (profile.owners.len() - 1) {
        return Err(Error::Capacity);
    }
    let held = held
        .iter()
        .map(|(seat, o, free)| (*seat, ManifestOffer::Legacy(o.clone()), *free))
        .collect::<Vec<_>>();
    select_public(profile, &held, None)?
        .map(|selected| {
            Ok(Selection {
                offers: selected
                    .offers
                    .into_iter()
                    .map(|o| o.legacy_offer().cloned().map_err(|_| Error::Nonce))
                    .collect::<Result<Vec<_>, _>>()?,
                groups: selected.groups,
            })
        })
        .transpose()
}
pub(crate) struct ManifestSelection {
    pub offers: Vec<ManifestOffer>,
    pub groups: Vec<Group>,
}
pub(crate) fn select_tally(
    profile: &Profile,
    policy: &super::tally_policy::Policy,
    view: &crate::table::tally_chain::View,
    held: &[(u8, super::tally_nonce::Offer, u32)],
) -> Result<Option<ManifestSelection>, Error> {
    profile.groups()?;
    let inventory_limit = super::tally_nonce::proposer_window_limit(profile.scheme);
    if held.len() > inventory_limit * (profile.owners.len() - 1) {
        return Err(Error::Capacity);
    }
    view.creation(policy).map_err(|_| Error::Profile)?;
    if profile.wallet != policy.wallet
        || profile.configuration != policy.configuration
        || profile.owners != policy.roster.iter().map(|p| p.0).collect::<Vec<_>>()
    {
        return Err(Error::Profile);
    }
    let held = held
        .iter()
        .filter(|(seat, o, _)| {
            *seat == o.header.owner && view.naming_eligible(&o.header, policy).is_ok()
        })
        .map(|(s, o, f)| (*s, ManifestOffer::Tally(o.clone()), *f))
        .collect::<Vec<_>>();
    let Some(selected) = select_public(profile, &held, Some(inventory_limit))? else {
        return Ok(None);
    };
    // Lower bound before adding the proposal/memo. The exact complete object
    // is checked again by Context before any immutable preparation is stored.
    let mut bytes = 3usize;
    for offer in &selected.offers {
        let ManifestOffer::Tally(o) = offer else {
            return Err(Error::Nonce);
        };
        bytes = bytes
            .checked_add(4 + o.encode().map_err(|_| Error::Nonce)?.len())
            .ok_or(Error::Capacity)?;
    }
    for group in &selected.groups {
        bytes = bytes
            .checked_add(5 + group.inputs.iter().map(|r| 99 + 2 * r.len()).sum::<usize>())
            .ok_or(Error::Capacity)?;
    }
    if bytes > super::sign_protocol::MAX_OBJECT_BYTES {
        return Err(Error::Capacity);
    }
    Ok(Some(selected))
}
// Replenishment can leave two generations of FROST offers live. Choose at most
// four windows per owner, counting a public pair only once across all of them.
fn overlapping_windows(
    held: &[(u8, ManifestOffer, u32)],
    windows: &[(usize, u32)],
    needed: usize,
) -> u16 {
    let mut locations = BTreeMap::new();
    for (window, &(position, free)) in windows.iter().enumerate() {
        for (index, pair) in held[position].1.nonces().iter().enumerate() {
            if free & (1u32 << index) != 0 {
                *locations.entry(pair).or_insert(0u16) |= 1u16 << window;
            }
        }
    }
    // At most eight eligible windows. Prefer fewer windows when they cover
    // the same demand, then the first combination in inventory order.
    let mut best = 0u16;
    let mut covered = 0;
    for subset in 1u16..(1u16 << windows.len()) {
        if subset.count_ones() as usize > MAX_WINDOWS_PER_OWNER {
            continue;
        }
        let count = locations
            .values()
            .filter(|&&mask| mask & subset != 0)
            .count()
            .min(needed);
        if count > covered || (count == covered && subset.count_ones() < best.count_ones()) {
            best = subset;
            covered = count;
        }
    }
    best
}
fn select_public(
    profile: &Profile,
    held: &[(u8, ManifestOffer, u32)],
    inventory_limit: Option<usize>,
) -> Result<Option<ManifestSelection>, Error> {
    let possible = profile.groups()?;
    let mut by_owner = BTreeMap::<u8, Vec<(usize, u32)>>::new();
    for (position, (seat, offer, free)) in held.iter().enumerate() {
        let scope = &offer.scope();
        if *seat == profile.proposer
            || profile.owners.get(*seat as usize) != Some(&scope.owner)
            || scope.proposer != profile.proposer
            || scope.wallet != profile.wallet
            || scope.configuration != profile.configuration
            || scope.scheme != profile.scheme
            || !offer.verify(scope)
        {
            continue;
        }
        if *free != 0 {
            by_owner.entry(*seat).or_default().push((position, *free));
        }
    }
    let mut points = BTreeMap::<u8, Vec<(usize, u8)>>::new();
    for (seat, windows) in by_owner {
        if inventory_limit.is_some_and(|limit| windows.len() > limit) {
            continue;
        }
        let chosen =
            (inventory_limit.is_some() && windows.len() > MAX_WINDOWS_PER_OWNER).then(|| {
                let groups = possible
                    .iter()
                    .filter(|&&mask| mask & (1 << seat) != 0)
                    .count();
                overlapping_windows(held, &windows, groups * usize::from(profile.inputs))
            });
        let mut distinct = BTreeSet::new();
        for (window, (position, free)) in windows.into_iter().enumerate() {
            if chosen.is_some_and(|subset| subset & (1u16 << window) == 0) {
                continue;
            }
            let offer = &held[position].1;
            for index in 0..offer.count() {
                if free & (1 << index) != 0 && distinct.insert(offer.nonces()[usize::from(index)]) {
                    points.entry(seat).or_default().push((position, index));
                }
            }
        }
    }
    let mut best = Vec::new();
    let mut best_score = (0usize, 0u32);
    // At most six groups are supported, so exhaustive choice is bounded and
    // avoids starving a ready group because another owner has no usable pool.
    for subset in 1usize..1 << possible.len() {
        let selected = possible
            .iter()
            .enumerate()
            .filter(|(i, _)| subset & (1 << i) != 0)
            .map(|(_, mask)| *mask)
            .collect::<Vec<_>>();
        let mut needs = BTreeMap::<u8, usize>::new();
        let mut owners = 0u32;
        for mask in &selected {
            owners |= *mask;
            for seat in 0..profile.owners.len() as u8 {
                if seat != profile.proposer && mask & (1 << seat) != 0 {
                    *needs.entry(seat).or_default() += profile.inputs as usize;
                }
            }
        }
        if needs
            .iter()
            .any(|(seat, count)| points.get(seat).map_or(0, Vec::len) < *count)
        {
            continue;
        }
        let score = (selected.len(), owners.count_ones());
        if score > best_score || (score == best_score && selected < best) {
            best = selected;
            best_score = score;
        }
    }
    if best.is_empty() {
        return Ok(None);
    }
    let mut cursors = BTreeMap::<u8, usize>::new();
    let mut groups = Vec::new();
    let mut used = BTreeSet::new();
    for mask in best {
        let mut inputs = Vec::new();
        for _ in 0..profile.inputs {
            let mut row = Vec::new();
            for seat in 0..profile.owners.len() as u8 {
                if seat == profile.proposer || mask & (1 << seat) == 0 {
                    continue;
                }
                let cursor = cursors.entry(seat).or_default();
                let (offer, index) = points[&seat][*cursor];
                *cursor += 1;
                used.insert(offer);
                row.push(NonceRef {
                    offer: offer as u8,
                    index,
                });
            }
            inputs.push(row);
        }
        groups.push(Group { mask, inputs });
    }
    let remap = used
        .iter()
        .enumerate()
        .map(|(new, old)| (*old as u8, new as u8))
        .collect::<BTreeMap<_, _>>();
    for group in &mut groups {
        for row in &mut group.inputs {
            for nonce in row {
                nonce.offer = remap[&nonce.offer];
            }
        }
    }
    let offers = used
        .into_iter()
        .map(|i| held[i].1.clone())
        .collect::<Vec<_>>();
    super::signing_layout::claims_windows(
        profile,
        &groups,
        &offers
            .iter()
            .map(|o| o.layout().map_err(|_| Error::Nonce))
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    Ok(Some(ManifestSelection { offers, groups }))
}
