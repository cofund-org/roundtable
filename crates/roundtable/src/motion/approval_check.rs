//! Retain an immutable public approval while verifying one partial at a time.
use super::*;
use std::{borrow::Borrow, task::Poll};

pub(crate) struct ApprovalCheck<C> {
    checked: C,
    cursor: ApprovalCursor,
}

/// Immutable public facts only. Matching these never preserves approval,
/// storage health, a live owner or permission to enter a private signer.
pub(crate) struct PublicContext {
    id: Id,
    profile: Profile,
    facts: Id,
    payment_facts: Id,
    baseline: Id,
    canonical: Psbt,
}
impl PublicContext {
    pub(crate) fn new(checked: &Checked) -> Self {
        Self {
            id: checked.id,
            profile: checked.profile.clone(),
            facts: checked.facts,
            payment_facts: checked.payment_facts,
            baseline: checked.baseline,
            canonical: checked.canonical.clone(),
        }
    }
    pub(crate) fn matches(&self, checked: &Checked) -> bool {
        self.id == checked.id
            && self.profile == checked.profile
            && self.facts == checked.facts
            && self.payment_facts == checked.payment_facts
            && self.baseline == checked.baseline
            && self.canonical == checked.canonical
    }
}

/// Borrow the current Checked on each turn instead of retaining a self-reference
/// or cloning its cryptographic sessions. A different context consumes the work.
pub(crate) struct ApprovalCursor(Option<Work>);
struct Work {
    context: PublicContext,
    approval: Approval,
    group: usize,
    input: usize,
}

impl<C: Borrow<Checked>> ApprovalCheck<C> {
    pub(crate) fn new(checked: C, approval: Approval, author: u8) -> Result<Self, Error> {
        let cursor = ApprovalCursor::new(checked.borrow(), approval, author)?;
        Ok(Self { checked, cursor })
    }
    pub(crate) fn step(&mut self) -> Result<Poll<VerifiedApproval>, Error> {
        self.cursor.step(self.checked.borrow())
    }
}

impl ApprovalCursor {
    pub(crate) fn new(original: &Checked, approval: Approval, author: u8) -> Result<Self, Error> {
        approval
            .validate_for(&original.manifest, &original.profile, author)
            .map_err(|_| Error::Binding)?;
        Ok(Self(Some(Work {
            context: PublicContext::new(original),
            approval,
            group: 0,
            input: 0,
        })))
    }

    /// Errors and completion consume the entire operation. A checked prefix
    /// cannot turn into an accepted contribution.
    pub(crate) fn step(&mut self, original: &Checked) -> Result<Poll<VerifiedApproval>, Error> {
        let mut work = self.0.take().ok_or(Error::Binding)?;
        if !work.context.matches(original) {
            return Err(Error::Binding);
        }
        let contribution = &work.approval.contributions[work.group];
        let input = u8::try_from(work.input).map_err(|_| Error::Binding)?;
        let session = original
            .sessions
            .get(&(contribution.group, input))
            .ok_or(Error::Binding)?;
        #[cfg(test)]
        approval_verification_observer::partial();
        session.verify(work.approval.author, contribution.partials[work.input])?;
        work.input += 1;
        if work.input == contribution.partials.len() {
            work.group += 1;
            work.input = 0;
        }
        if work.group == work.approval.contributions.len() {
            return Ok(Poll::Ready(VerifiedApproval {
                approval: work.approval,
                facts: original.facts,
            }));
        }
        self.0 = Some(work);
        Ok(Poll::Pending)
    }
}
