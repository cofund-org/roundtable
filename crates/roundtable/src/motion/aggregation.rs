//! Cooperative public signature aggregation on one immutable checked manifest.
use super::*;
use std::{borrow::Borrow, task::Poll};

/// Ownership may be borrowed by a synchronous caller or retained as an Arc.
/// No partial vector of final signatures leaves this operation.
pub(crate) struct Aggregation<C>(Option<Work<C>>);
struct Work<C> {
    checked: C,
    partials: BTreeMap<(u32, u8, u8), [u8; 32]>,
    signatures: Vec<[u8; 64]>,
}
impl<C: Borrow<Checked>> Aggregation<C> {
    pub(crate) fn new(checked: C, approvals: &[VerifiedApproval]) -> Result<Self, Error> {
        let original = checked.borrow();
        let mut partials = BTreeMap::new();
        for verified in approvals {
            let a = &verified.approval;
            if a.manifest != original.id || verified.facts != original.facts {
                return Err(Error::Binding);
            }
            for contribution in &a.contributions {
                for (index, partial) in contribution.partials.iter().enumerate() {
                    if let Some(old) =
                        partials.insert((contribution.group, index as u8, a.author), *partial)
                    {
                        if old != *partial {
                            return Err(Error::Proof);
                        }
                    }
                }
            }
        }
        let signatures = Vec::with_capacity(usize::from(original.profile.inputs));
        Ok(Self(Some(Work {
            checked,
            partials,
            signatures,
        })))
    }

    /// Check at most one Bitcoin input. Error or completion consumes the job.
    #[cfg(test)]
    pub(crate) fn step(&mut self) -> Result<Poll<Option<Vec<[u8; 64]>>>, Error> {
        self.step_with(|_, signatures| Ok(signatures))
    }

    pub(crate) fn step_completion(&mut self) -> Result<Poll<Option<VerifiedCompletion>>, Error> {
        self.step_with(|checked, signatures| {
            let mut psbt = checked.canonical.clone();
            for (input, signature) in psbt.inputs.iter_mut().zip(signatures) {
                input.tap_key_sig = Some(
                    bitcoin::taproot::Signature::from_slice(&signature)
                        .map_err(|_| Error::Proof)?,
                );
            }
            Ok(VerifiedCompletion {
                wallet: checked.profile.wallet,
                configuration: checked.profile.configuration,
                baseline: checked.baseline,
                psbt,
            })
        })
    }

    fn step_with<T>(
        &mut self,
        finish: impl FnOnce(&Checked, Vec<[u8; 64]>) -> Result<T, Error>,
    ) -> Result<Poll<Option<T>>, Error> {
        let mut work = self.0.take().ok_or(Error::Binding)?;
        let original = work.checked.borrow();
        let input = u8::try_from(work.signatures.len()).map_err(|_| Error::Binding)?;
        for group in &original.manifest.groups {
            let mut all = Vec::with_capacity(usize::from(original.profile.threshold));
            for seat in 0..original.profile.owners.len() as u8 {
                if group.mask & (1 << seat) == 0 {
                    continue;
                }
                if seat == original.profile.proposer {
                    all.push((seat, group.inputs[usize::from(input)].proposer_partial));
                } else if let Some(partial) = work.partials.get(&(group.mask, input, seat)) {
                    all.push((seat, *partial));
                }
            }
            if all.len() != usize::from(original.profile.threshold) {
                continue;
            }
            let signature = original
                .sessions
                .get(&(group.mask, input))
                .ok_or(Error::Binding)?
                .aggregate(&all)?;
            work.signatures.push(signature);
            if work.signatures.len() == usize::from(original.profile.inputs) {
                return Ok(Poll::Ready(Some(finish(original, work.signatures)?)));
            }
            self.0 = Some(work);
            return Ok(Poll::Pending);
        }
        Ok(Poll::Ready(None))
    }
}
