//! A selected retired payment can outlive all private work and its admitted
//! session records. Reconstruct signer rows from public originals a component
//! at a time. A continuation never publishes rows or mutates wallet storage.
//! Only a new observation with matching current sources can consume its result.
use super::{mark_manifest_seats, Member, RetainedMessages, SpendError};
use crate::{
    motion::{
        sign_protocol::{Approval, Fragment, Manifest},
        signing_context::{ApprovalCheck, Checked, Context, ManifestCheck, VerifiedApproval},
    },
    table::{fixed_proposing::PublicPolicy, seams::WalletView},
};
use bitcoin::Txid;
use std::{sync::Arc, task::Poll};

#[path = "held_signer_read.rs"]
pub(in crate::table::member) mod held;

type Rows = Vec<(u8, bool, bool)>;

struct Root {
    author: u8,
    object: [u8; 32],
    policy: PublicPolicy,
    context: Context,
    manifest: Arc<Manifest>,
    warm: Option<Arc<Checked>>,
}

impl Root {
    fn matches(&self, current: &Self) -> bool {
        // The object digest binds bytes obtained from protected storage or
        // the complete authenticated fragment assembly.
        self.author == current.author
            && self.object == current.object
            && self.policy == current.policy
            && self.context.same_observed_context(&current.context)
    }
}

#[derive(Default)]
struct Roots {
    inputs: Vec<Root>,
    next: usize,
    work: Option<ManifestCheck>,
    checked: Vec<Arc<Checked>>,
    failed: bool,
}

impl Roots {
    fn pending(&self) -> bool {
        self.next < self.inputs.len()
    }

    fn step(&mut self, required: bool) {
        let root = &self.inputs[self.next];
        if let Some(proof) = &root.warm {
            self.checked.push(Arc::clone(proof));
            self.next += 1;
            return;
        }
        // The journal can expose the very same proposer original through a
        // session slot and a local record. Preserve both source validations,
        // but run its mathematics once for this exact context and policy.
        if required && self.work.is_none() {
            if let Some((_, proof)) = self.inputs[..self.next]
                .iter()
                .zip(&self.checked)
                .find(|(earlier, _)| earlier.matches(root))
            {
                self.checked.push(Arc::clone(proof));
                self.next += 1;
                return;
            }
        }
        if self.work.is_none() {
            self.work = root
                .policy
                .begin_check(&root.context, (*root.manifest).clone(), root.author)
                .ok();
        }
        if let Some(work) = &mut self.work {
            match work.step() {
                Ok(Poll::Pending) => return,
                Ok(Poll::Ready(checked)) => self.checked.push(Arc::new(checked)),
                Err(_) => self.failed |= required,
            }
        } else {
            self.failed |= required;
        }
        self.work = None;
        self.next = if self.failed {
            self.inputs.len()
        } else {
            self.next + 1
        };
    }
}

struct Votes {
    inputs: Vec<(u8, Approval)>,
    next: usize,
    work: Option<ApprovalCheck<Arc<Checked>>>,
    rows: Rows,
    proofs: Vec<VerifiedApproval>,
}
impl Votes {
    fn new(inputs: Vec<(u8, Approval)>, sessions: &[Arc<Checked>], seats: usize) -> Self {
        let mut rows = (0..seats as u8)
            .map(|s| (s, false, false))
            .collect::<Rows>();
        for checked in sessions {
            mark_manifest_seats(checked, &mut rows);
        }
        let mut proofs = Vec::new();
        // A verified original for this exact session requires no new turn,
        // provided the caller has just reauthenticated the approval source.
        for (author, approval) in &inputs {
            let Some(proof) = sessions
                .iter()
                .find(|s| s.id() == approval.manifest)
                .and_then(|s| s.cached_public_approval(approval, *author))
            else {
                break;
            };
            rows[usize::from(*author)].2 = true;
            proofs.push(proof);
        }
        Self {
            inputs,
            next: proofs.len(),
            work: None,
            rows,
            proofs,
        }
    }

    fn pending(&self) -> bool {
        self.next < self.inputs.len()
    }

    fn step(&mut self, sessions: &[Arc<Checked>]) {
        let (author, approval) = &self.inputs[self.next];
        let Some(checked) = sessions.iter().find(|s| s.id() == approval.manifest) else {
            self.next += 1;
            return;
        };
        if self.work.is_none() {
            if let Some(proof) = checked.cached_public_approval(approval, *author) {
                self.rows[usize::from(*author)].2 = true;
                self.proofs.push(proof);
                self.next += 1;
                return;
            }
            self.work = ApprovalCheck::new(Arc::clone(checked), approval.clone(), *author).ok();
        }
        if let Some(work) = &mut self.work {
            match work.step() {
                Ok(Poll::Pending) => return,
                Ok(Poll::Ready(proof)) => {
                    checked.remember_public_approval(&proof);
                    self.rows[usize::from(*author)].2 = true;
                    self.proofs.push(proof);
                }
                Err(_) => {}
            }
        }
        self.work = None;
        self.next += 1;
    }
}

pub(in crate::table::member) struct RetiredRead {
    txid: Txid,
    held: Vec<Arc<Checked>>,
    identity: super::super::Identity,
    roots: Roots,
    votes: Option<Votes>,
}

impl Member {
    /// Observe an exact selected proposal, including its held sessions. Retirement may leave
    /// only public fragments. In that case a cold read returns Pending while
    /// the same member's existing public continuation verifies those originals.
    /// A different selection abandons the volatile observation. No read or
    /// continuation grants a signing permit or reacquires an old private act.
    pub fn observe_proposal_contributions(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<Poll<Rows>, SpendError> {
        self.observe_signer_rows(wallet, txid, true)
    }

    pub(in crate::table::member) fn observe_signer_rows(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        selected: bool,
    ) -> Result<Poll<Rows>, SpendError> {
        if self.tally.is_none() {
            return self.proposal_contributions(wallet, txid).map(Poll::Ready);
        }
        // A post-commit receipt is advisory. It cannot replace another
        // payment's signer-row observation just because its command finished.
        if !selected
            && self
                .retired_signer_read
                .as_ref()
                .is_some_and(|r| r.txid != *txid)
        {
            return Ok(Poll::Pending);
        }
        // An unreadable source leaves no publishable cached observation.
        let old = self.retired_signer_read.take();
        let held = match self.observe_held_proofs(wallet, txid, selected)? {
            Poll::Ready(result) => result.sessions,
            Poll::Pending => return Ok(Poll::Pending),
        };
        super::super::fixed_session::measure_public_work("retired-signer-read", || {
            self.observe_retired_rows(wallet, txid, held, old)
        })
    }

    fn observe_retired_rows(
        &mut self,
        wallet: &impl WalletView,
        txid: &Txid,
        held: Vec<Arc<Checked>>,
        old: Option<Box<RetiredRead>>,
    ) -> Result<Poll<Rows>, SpendError> {
        let old = old.filter(|read| {
            read.txid == *txid
                && read.identity == self.identity
                && read.held.len() == held.len()
                && read.held.iter().zip(&held).all(|(a, b)| Arc::ptr_eq(a, b))
        });
        // An unfinished proof has no publishable rows. Do not repeatedly open
        // every seal merely to return Pending. The delivery read below always
        // reauthenticates the current sources and resolves their full context.
        if let Some(read) = old.as_ref() {
            if read.roots.pending() || read.votes.as_ref().is_some_and(Votes::pending) {
                if self
                    .proposal_inputs(txid)?
                    .iter()
                    .any(|coin| wallet.resolve(coin).is_none())
                {
                    return Err(SpendError::UnknownInput);
                }
                self.retired_signer_read = old;
                return Ok(Poll::Pending);
            }
        }
        let RetainedMessages {
            fragments,
            mut approvals,
        } = self.retained_signer_messages(txid)?;
        let mut inputs = Vec::new();
        for ((author, object), mut parts) in fragments {
            if held.iter().any(|s| s.id() == object) {
                continue;
            }
            parts.sort_by_key(|part| part.index);
            parts.dedup();
            let Ok(bytes) = Fragment::assemble(author, &parts) else {
                continue;
            };
            let Ok(manifest) = Manifest::decode(&bytes) else {
                continue;
            };
            if manifest.proposal.txid().ok() != Some(*txid) {
                continue;
            }
            let context = self.fixed_context(wallet, &manifest.proposal.psbt, author)?;
            let Some(policy) = self.observed_manifest_policy(&manifest)? else {
                continue;
            };
            inputs.push(Root {
                author,
                object,
                policy,
                context,
                manifest: Arc::new(manifest),
                warm: None,
            });
        }

        let mut read = old
            .filter(|read| {
                read.txid == *txid
                    && read.roots.inputs.len() == inputs.len()
                    && read
                        .roots
                        .inputs
                        .iter()
                        .zip(&inputs)
                        .all(|(a, b)| a.matches(b))
            })
            .unwrap_or_else(|| {
                #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                if held.is_empty() && !inputs.is_empty() && std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    use bitcoin::hex::DisplayHex as _;
                    let retired = match self.ledger.fixed_payment(txid) {
                        Ok(Some(payment)) if payment.private_work_retired => "true",
                        Ok(Some(_)) => "false",
                        Ok(None) => "absent",
                        Err(_) => "unreadable",
                    };
                    for root in &inputs {
                        eprintln!(
                            "Tally retired sources: txid={txid} held=0 fragments={} private_retired={retired} original={}",
                            inputs.len(), root.object.to_lower_hex_string()
                        );
                    }
                }
                Box::new(RetiredRead {
                    txid: *txid,
                    held: held.clone(),
                    identity: self.identity.clone(),
                    roots: Roots {
                        inputs,
                        next: 0,
                        work: None,
                        checked: held,
                        failed: false,
                    },
                    votes: None,
                })
            });
        let result = if read.roots.pending() {
            Poll::Pending
        } else {
            self.append_stored_approvals(
                txid,
                read.roots.checked.iter().map(|s| s.id()),
                &mut approvals,
            )?;
            let votes = match &mut read.votes {
                Some(votes) if votes.inputs == approvals => votes,
                other => other.insert(Votes::new(
                    approvals,
                    &read.roots.checked,
                    self.identity.members,
                )),
            };
            if votes.pending() {
                Poll::Pending
            } else {
                Poll::Ready(votes.rows.clone())
            }
        };
        self.retired_signer_read = Some(read);
        Ok(result)
    }

    pub(in crate::table::member) fn retired_signer_step_ready(&self) -> bool {
        self.retired_signer_read.as_ref().is_some_and(|read| {
            read.roots.pending() || read.votes.as_ref().is_some_and(Votes::pending)
        })
    }

    pub(in crate::table::member) fn step_retired_signer_read(&mut self) -> bool {
        use super::super::fixed_session::measure_public_work;
        let Some(read) = &mut self.retired_signer_read else {
            return false;
        };
        if read.roots.pending() {
            measure_public_work("retired-manifest-step", || read.roots.step(false));
            return true;
        }
        if let Some(votes) = read.votes.as_mut().filter(|v| v.pending()) {
            measure_public_work("retired-approval-step", || votes.step(&read.roots.checked));
            return true;
        }
        false
    }
}
