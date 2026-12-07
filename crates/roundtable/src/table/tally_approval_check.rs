//! One complete public vector, with no custody or private continuation.
use super::*;
use crate::motion::{
    sign_protocol::Approval,
    signing_context::{ApprovalCursor, PublicContext, VerifiedApproval},
};

pub(crate) struct Inspection {
    act: Act,
    context: PublicContext,
    approval: Approval,
    work: Work,
}
enum Work {
    Checking(ApprovalCursor),
    Verified(VerifiedApproval),
}
impl Inspection {
    pub(crate) fn new(
        ledger: &Ledger,
        checked: &Checked,
        author: u8,
        groups: &[u32],
    ) -> Result<Option<Self>, Error> {
        let plan = checked.plan(author, groups).map_err(|_| Error::Binding)?;
        let Some(act) = ledger.fixed_act_lookup(plan.id().map_err(|_| Error::Binding)?)? else {
            return Ok(None);
        };
        if !act.tally_profile || act.plan != plan {
            return Err(Error::Binding);
        }
        let approval = if let Some(result) = &act.result {
            Approval::decode(&ledger.fixed_read(result)?).map_err(|_| Error::Binding)?
        } else {
            let Some(state) = act.tally.as_ref().filter(|state| state.complete()) else {
                return Ok(None);
            };
            checked
                .tally_saved_approval_body(&plan, state)
                .map_err(|_| Error::Crypto)?
        };
        if approval.selected() != groups {
            return Err(Error::Binding);
        }
        let work = match checked.cached_public_approval(&approval, author) {
            Some(proof) => Work::Verified(proof),
            None => Work::Checking(
                ApprovalCursor::new(checked, approval.clone(), author)
                    .map_err(|_| Error::Binding)?,
            ),
        };
        Ok(Some(Self {
            act,
            context: PublicContext::new(checked),
            approval,
            work,
        }))
    }

    pub(crate) fn id(&self) -> Id {
        self.act.plan.id().expect("validated public plan")
    }
    pub(crate) fn txid(&self) -> bitcoin::Txid {
        use bitcoin::hashes::Hash;
        bitcoin::Txid::from_byte_array(self.act.txid)
    }

    /// The caller consumes this job on error. A valid prefix is never output.
    pub(crate) fn step(
        &mut self,
        ledger: &Ledger,
        checked: &Checked,
        author: u8,
        groups: &[u32],
    ) -> Result<Poll<Act>, Error> {
        if !self.context.matches(checked)
            || checked.plan(author, groups).map_err(|_| Error::Binding)? != self.act.plan
            || ledger.fixed_act(self.id())? != self.act
            // Checked already validated the canonical manifest behind this ID.
            // Hash the current authenticated file with the same object domain as
            // Manifest::id and transport reassembly; never retain availability.
            || crate::motion::sign_protocol::digest(
                b"object", &ledger.fixed_read(&self.act.manifest)?,
            ) != checked.id()
        {
            return Err(Error::Binding);
        }
        if let Some(result) = &self.act.result {
            if Approval::decode(&ledger.fixed_read(result)?).map_err(|_| Error::Binding)?
                != self.approval
            {
                return Err(Error::Binding);
            }
        }
        if let Work::Checking(cursor) = &mut self.work {
            match cursor.step(checked).map_err(|_| Error::Crypto)? {
                Poll::Pending => return Ok(Poll::Pending),
                Poll::Ready(proof) => self.work = Work::Verified(proof),
            }
        }
        let Work::Verified(proof) = &self.work else {
            unreachable!()
        };
        checked.remember_public_approval(proof);
        Ok(Poll::Ready(self.act.clone()))
    }

    /// Accept only the original FixedApprovalFlight's already validated receipt.
    /// The next step still reads the current protected result before output.
    pub(crate) fn saved(&mut self, act: Act) -> Result<(), Error> {
        let mut original = act.clone();
        original.result = self.act.result.clone();
        original.remaining = self.act.remaining;
        if !matches!(self.work, Work::Verified(_))
            || self.act.result.is_some()
            || act.result.is_none()
            || original != self.act
        {
            return Err(Error::Binding);
        }
        self.act = act;
        Ok(())
    }

    pub(crate) fn proof(&self) -> Result<&VerifiedApproval, Error> {
        match &self.work {
            Work::Verified(proof) => Ok(proof),
            Work::Checking(_) => Err(Error::Binding),
        }
    }

    pub(crate) fn into_proof(self, id: Id) -> Result<VerifiedApproval, Error> {
        if self.id() != id || self.act.result.is_none() {
            return Err(Error::Binding);
        }
        match self.work {
            Work::Verified(proof) => Ok(proof),
            Work::Checking(_) => Err(Error::Binding),
        }
    }
}
