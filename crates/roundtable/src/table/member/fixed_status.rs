//! Display projection of saved consent, verified contributions and delivery.
//! It grants no private signing or broadcast permission.
use super::{Member, SpendError};
use crate::motion::sign_protocol::{Approval, Fragment};
use bitcoin::Txid;
use std::collections::BTreeMap;

#[path = "retired_signer_read.rs"]
pub(super) mod retired_read;

struct RetainedMessages {
    fragments: BTreeMap<(u8, [u8; 32]), Vec<Fragment>>,
    approvals: Vec<(u8, Approval)>,
}

fn mark_manifest_seats(
    checked: &crate::motion::signing_context::Checked,
    rows: &mut [(u8, bool, bool)],
) {
    let proposer = checked.profile().proposer;
    rows[usize::from(proposer)] = (proposer, true, true);
    for (seat, prepared, _) in rows {
        *prepared |= checked
            .manifest()
            .groups
            .iter()
            .any(|g| g.mask & (1 << *seat) != 0);
    }
}

pub(super) struct FixedView {
    pub state: &'static str,
    pub approved: bool,
    pub prepared: bool,
    pub signature_saved: bool,
    pub signature_queued: bool,
    pub signature_accepted: bool,
    pub nonce_seats: usize,
    pub signatures: usize,
}
impl Member {
    pub(super) fn fixed_view(&self, txid: &Txid) -> Result<FixedView, SpendError> {
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let authorization = self.ledger.exact_authorization(txid)?;
        let approved = authorization.as_ref().is_some_and(|a| {
            !a.recovered
                && a.incarnation == lifecycle.incarnation
                && a.state != crate::store::latch::LatchState::Released
        });
        let signed = authorization.as_ref().is_some_and(|a| {
            matches!(
                a.state,
                crate::store::latch::LatchState::Signed | crate::store::latch::LatchState::Released
            )
        });
        let row = self.ledger.motion_summary(txid)?;
        let payment = self.ledger.fixed_payment(txid)?;
        let complete = payment.as_ref().is_some_and(|p| p.completion.is_some());
        let readable = complete && self.ledger.fixed_completion_payload(txid).is_ok();
        let prepared = self
            .ledger
            .fixed_local_work_prepared(txid, self.identity.my_slot)?;
        let manifest = !self.ledger.fixed_session_proposers(txid)?.is_empty()
            || self
                .ledger
                .fixed_proposer_for_payment(txid, self.identity.my_slot)?
                .is_some_and(|p| p.manifest.is_some());
        let (queued, accepted) = self.ledger.fixed_local_delivery(txid, self.seal.public())?;
        let attention = self.ledger.musig2_status(txid)?;
        let marker_unavailable = attention.as_deref() == Some("local_marker_unavailable");
        let state = if lifecycle.closed() || lifecycle.local_declined || lifecycle.discarded {
            "closed"
        } else if complete && !readable {
            "completion_unavailable"
        } else if complete || lifecycle.quorum_complete {
            "complete"
        } else if lifecycle.dispatch_paused {
            "paused"
        } else if !approved {
            "needs_approval"
        } else if matches!(
            attention.as_deref(),
            Some("local_capacity" | "local_evidence_unavailable" | "public_evidence_unavailable")
        ) {
            "resource_unavailable"
        } else if attention.as_deref() == Some("local_payment_fault") {
            "local_fault"
        } else if !self.ledger.musig2_chain_fresh(txid) {
            "needs_chain_refresh"
        } else if marker_unavailable && !signed {
            "needs_unlock"
        } else if !manifest {
            "waiting_for_nonces"
        } else if signed {
            "waiting_for_signatures"
        } else {
            "preparing"
        };
        Ok(FixedView {
            state,
            approved,
            prepared: prepared || signed,
            signature_saved: signed,
            signature_queued: queued,
            signature_accepted: accepted,
            nonce_seats: if manifest {
                usize::from(self.identity.threshold)
            } else {
                0
            },
            signatures: if complete || lifecycle.quorum_complete {
                usize::from(self.identity.threshold)
            } else {
                row.map_or(0, |r| r.signatures as usize)
            },
        })
    }
}

impl Member {
    /// Observe only this member's signer bit for post-commit feedback. A
    /// pending public check cannot alter the durable outcome or select a
    /// payment on behalf of the user. The next current read may recover it.
    pub fn observe_approval_signature(
        &mut self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &Txid,
    ) -> Result<std::task::Poll<bool>, SpendError> {
        let rows = super::fixed_session::measure_public_work("approval-receipt-read", || {
            self.observe_signer_rows(wallet, txid, false)
        })?;
        Ok(rows.map(|rows| {
            rows.iter()
                .any(|(seat, _, signed)| *seat == self.identity.my_slot && *signed)
        }))
    }

    /// Member badges come from authenticated complete vectors. A final group
    /// signature alone does not reveal which threshold subset contributed.
    pub(super) fn fixed_contributions(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &Txid,
    ) -> Result<Vec<(u8, bool, bool)>, SpendError> {
        super::fixed_session::measure_public_work("contributions", || {
            self.fixed_contributions_inner(wallet, txid)
        })
    }

    fn retained_signer_messages(&self, txid: &Txid) -> Result<RetainedMessages, SpendError> {
        use crate::envelope::{open::open_seal, payload::Payload};
        let mut fragments = BTreeMap::<(u8, [u8; 32]), Vec<Fragment>>::new();
        let mut approvals = Vec::new();
        for original in self.ledger.retained_artifacts(txid)? {
            let opened = open_seal(&self.stream, &self.identity.wallet_id, &original.seal_json)
                .map_err(|_| SpendError::InvalidPayment)?;
            let Some(author) = self
                .joins
                .iter()
                .find(|(_, (key, _))| *key == opened.author)
                .map(|(seat, _)| *seat)
            else {
                continue;
            };
            if let Payload::FixedSigning {
                wallet_id,
                unsigned_txid,
                body,
            } = opened.payload
            {
                if wallet_id != self.identity.wallet_id || unsigned_txid != *txid {
                    return Err(SpendError::InvalidPayment);
                }
                if let Ok(fragment) = Fragment::decode(&body) {
                    if fragment.author == author {
                        fragments
                            .entry((author, fragment.object))
                            .or_default()
                            .push(fragment);
                    }
                } else if let Ok(approval) = Approval::decode(&body) {
                    approvals.push((author, approval));
                }
            }
        }
        Ok(RetainedMessages {
            fragments,
            approvals,
        })
    }

    fn append_stored_approvals(
        &self,
        txid: &Txid,
        manifests: impl Iterator<Item = [u8; 32]>,
        approvals: &mut Vec<(u8, crate::motion::sign_protocol::Approval)>,
    ) -> Result<(), SpendError> {
        use crate::{motion::sign_protocol::Approval, store::orderings::fixed_inbox::Table};
        let owners = self.joins.values().map(|(key, _)| *key).collect::<Vec<_>>();
        let table = Table {
            wallet: self.identity.wallet_id,
            configuration: self
                .ledger
                .current_configuration_id()?
                .ok_or(SpendError::NotFormed)?,
            scheme: self.fixed_scheme()?,
            owners: &owners,
            local: Some(self.identity.my_slot),
        };
        let mut slots = std::collections::BTreeSet::new();
        for id in manifests {
            slots.extend(self.ledger.fixed_session_approvals(txid, id)?);
        }
        for slot in slots {
            let object = self.ledger.fixed_read_object(slot)?;
            if object.verify_origins(&self.stream, &table).is_ok() {
                if let Ok(approval) = Approval::decode(&object.body) {
                    approvals.push((object.author, approval));
                }
            }
        }
        Ok(())
    }

    fn fixed_contributions_inner(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &Txid,
    ) -> Result<Vec<(u8, bool, bool)>, SpendError> {
        let mut sessions = self.fixed_held_sessions(wallet, txid)?;
        let RetainedMessages {
            fragments,
            mut approvals,
        } = self.retained_signer_messages(txid)?;
        // Proposer private-work cleanup retains the original public fragments.
        for ((author, id), mut parts) in fragments {
            if sessions.iter().any(|s| s.id() == id) {
                continue;
            }
            parts.sort_by_key(|f| f.index);
            parts.dedup();
            let Ok(body) = Fragment::assemble(author, &parts) else {
                continue;
            };
            if let Some(checked) = self.fixed_checked_fragments(wallet, &body, author, txid)? {
                sessions.push(checked);
            }
        }
        self.append_stored_approvals(txid, sessions.iter().map(|s| s.id()), &mut approvals)?;
        let mut result = (0..self.identity.members as u8)
            .map(|s| (s, false, false))
            .collect::<Vec<_>>();
        for checked in sessions {
            mark_manifest_seats(&checked, &mut result);
            for (author, approval) in &approvals {
                if self
                    .verify_authenticated_approval(&checked, approval.clone(), *author)
                    .is_some()
                {
                    result[*author as usize].2 = true;
                }
            }
        }
        Ok(result)
    }
}
