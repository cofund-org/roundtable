//! Native authenticated-input adapter for the shared advisory reducer.
use super::signing_context::{Checked, VerifiedApproval};
pub(crate) use roundtable_core::motion::tally_readiness::*;
use std::collections::BTreeSet;

/// Cryptographically checked public contributions are the only way to satisfy
/// a missing author's contribution. Nonce state and reservations never do so.
pub(crate) fn assess(
    checked: &Checked,
    approvals: &[VerifiedApproval],
    authors: &[Author],
) -> Result<Assessment, Error> {
    let profile = checked.profile();
    let masks = checked
        .manifest()
        .groups
        .iter()
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let mut verified = BTreeSet::new();
    for proof in approvals {
        let approval = proof.approval();
        if approval.manifest != checked.id() || proof.facts() != checked.facts() {
            return Err(Error::Binding);
        }
        // A VerifiedApproval has already checked the exact input count and
        // each partial. Public subsets of groups remain admissible; the local
        // producer's whole-vector rule is not an extra wire-admission rule.
        verified.extend(
            approval
                .contributions
                .iter()
                .map(|c| (c.group, approval.author)),
        );
    }
    reduce(
        profile.owners.len(),
        profile.threshold,
        profile.proposer,
        &masks,
        &verified.into_iter().collect::<Vec<_>>(),
        authors,
    )
}
