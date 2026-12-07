//! One original incoming approval is checked before ordinary inbox adoption.
use super::*;
use crate::motion::signing_context::{ApprovalCheck, VerifiedApproval};
use crate::store::orderings::fixed_inbox::Object;
use crate::table::fixed_proposing::PublicPolicy;
use crate::table::member::fixed_status::retired_read::held::{HeldProof, ProofUse};

pub(super) struct IncomingApproval {
    approval: sign_protocol::Approval,
    roots: HeldProof,
    bound: Option<BoundApproval>,
}

struct BoundApproval {
    checked: Arc<Checked>,
    policy: PublicPolicy,
    state: State,
}

enum State {
    Checking(ApprovalCheck<Arc<Checked>>),
    Verified(VerifiedApproval),
}

impl IncomingApproval {
    pub(super) fn checking(&self) -> bool {
        self.roots.pending()
            || self
                .bound
                .as_ref()
                .is_none_or(|bound| matches!(bound.state, State::Checking(_)))
    }

    pub(super) fn checks_manifest(&self, id: [u8; 32]) -> bool {
        // This is ownership advice only. The original still has to verify.
        self.approval.manifest == id
    }
}

impl Member {
    fn authenticate_approval_source(
        &self,
        object: &Object,
        checked: &Checked,
    ) -> Result<(), SpendError> {
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        object
            .verify_origins(
                &self.stream,
                &Table {
                    wallet: self.identity.wallet_id,
                    configuration: checked.profile().configuration,
                    scheme: self.fixed_scheme()?,
                    owners: &owners,
                    local: Some(self.identity.my_slot),
                },
            )
            .map_err(|_| SpendError::InvalidPayment)
    }

    pub(super) fn fixed_progress_incoming_approval(
        &mut self,
        wallet: &impl super::super::WalletView,
        object: &Object,
        now: u64,
        public_step_only: bool,
    ) -> Result<Poll<()>, SpendError> {
        self.ensure_usable()?;
        let mut owner = if let Some(owner) = self.fixed_inbox_check.take() {
            if owner.object != *object {
                return Err(LedgerError::ContextMismatch.into());
            }
            owner
        } else {
            let approval = sign_protocol::Approval::decode(&object.body)
                .map_err(|_| SpendError::InvalidPayment)?;
            Box::new(InboxCheck {
                object: object.clone(),
                proof: InboxProof::Approval(Box::new(IncomingApproval {
                    approval,
                    roots: HeldProof::default(),
                    bound: None,
                })),
            })
        };
        let InboxProof::Approval(pending) = &mut owner.proof else {
            return Err(LedgerError::ContextMismatch.into());
        };
        // The original manifest has its own public work before any approval
        // partial. One turn may decode an original or check one component;
        // it never cold-verifies an entire retained session inline.
        if pending.roots.step() {
            self.fixed_inbox_check = Some(owner);
            return Ok(Poll::Pending);
        }
        let evidence = measure_public_work("inbox-original-read", || {
            self.observe_owned_held_proofs(
                wallet,
                &object.txid,
                &mut pending.roots,
                ProofUse::ScopeRoots,
            )
        })?;
        let current = match evidence {
            Poll::Pending => {
                self.fixed_inbox_check = Some(owner);
                return Ok(Poll::Pending);
            }
            Poll::Ready(evidence) => evidence
                .sessions
                .into_iter()
                .find(|checked| checked.id() == pending.approval.manifest)
                .ok_or(SpendError::NoSuchMotion)?,
        };
        // Reopen/authenticate the current approval and original on every
        // delivery, including after cache eviction and before final adoption.
        self.authenticate_approval_source(object, &current)?;
        let policy = PublicPolicy::load(&self.ledger, current.manifest())
            .map_err(|_| SpendError::InvalidPayment)?;
        if let Some(bound) = &pending.bound {
            if policy != bound.policy || !current.same_public_context(&bound.checked) {
                return Err(SpendError::ReviewChanged);
            }
        } else {
            let state = match current.cached_public_approval(&pending.approval, object.author) {
                Some(verified) => State::Verified(verified),
                None => State::Checking(
                    ApprovalCheck::new(
                        Arc::clone(&current),
                        pending.approval.clone(),
                        object.author,
                    )
                    .map_err(|_| SpendError::InvalidPayment)?,
                ),
            };
            pending.bound = Some(BoundApproval {
                checked: Arc::clone(&current),
                policy,
                state,
            });
        }
        let bound = pending.bound.as_mut().ok_or(LedgerError::ContextMismatch)?;
        if let State::Checking(work) = &mut bound.state {
            let next = measure_public_work("inbox-approval-step", || work.step())
                .map_err(|_| SpendError::InvalidPayment)?;
            match next {
                Poll::Ready(proof) => bound.state = State::Verified(proof),
                Poll::Pending => {
                    self.fixed_inbox_check = Some(owner);
                    return Ok(Poll::Pending);
                }
            }
        }
        if public_step_only {
            // The original remains queued in protected storage. Keep the proof
            // itself, independent of cache eviction, for ordinary adoption.
            self.fixed_inbox_check = Some(owner);
            return Ok(Poll::Pending);
        }
        let bound = pending.bound.take().ok_or(LedgerError::ContextMismatch)?;
        let State::Verified(proof) = bound.state else {
            return Err(LedgerError::ContextMismatch.into());
        };
        current.remember_public_approval(&proof);
        let progress =
            self.fixed_complete_with_approval(wallet, &current, now, Some((object, proof)))?;
        Ok(if progress.pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        })
    }
}
