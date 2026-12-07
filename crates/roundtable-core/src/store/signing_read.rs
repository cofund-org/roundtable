//! Owned facts for the existing fixed-signing policy check. The adapter must
//! bind the read to one store revision and validate that revision before use.
//! This check has no clock, chain freshness, relay evidence or private permit.
use super::{
    fixed_acts::Act,
    proposals::{ExactAuthorization, LatchState, ProposalLifecycle},
};
use bitcoin::{hashes::Hash, Txid};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningRead {
    pub txid: Txid,
    pub work_closed: bool,
    pub authorization: Option<ExactAuthorization>,
    pub lifecycle: Option<ProposalLifecycle>,
    pub payment_complete: bool,
}

/// Durable checkpoint facts only. A decoded confirmation is not proof that
/// the original relay exchange is still live.
#[cfg(feature = "experimental-tally")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CheckpointRead {
    pub history: [u8; 32],
    pub scope: super::tally_checkpoints::Scope,
    pub held: bool,
    pub slot: super::tally_checkpoints::Slot,
}

/// Facts consumed together at Tally entry and again after its Entering receipt.
/// Hosts bind the entire value to one read revision. It contains no secret or
/// live authorization, and cannot recreate an Entered continuation.
#[cfg(feature = "experimental-tally")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TallyPrivateRead {
    pub act: Act,
    pub signing: SigningRead,
    pub checkpoint: CheckpointRead,
    pub current_policy: Option<[u8; 32]>,
    /// Derived by `tally_private_resources_live` from the same protected read.
    /// Unlike public-result recovery, private work requires every local resource.
    pub resources_live: bool,
}

/// Local negative state fences private work even while its original relay
/// confirmation remains live. This is a durable eligibility check, not a permit.
/// Public recovery deliberately uses its separate, less restrictive claim rule.
#[cfg(feature = "experimental-tally")]
pub fn tally_private_resources_live(
    act: &Act,
    supply: &super::tally_supply::Index,
    allocations: &super::nonce_windows::Index,
) -> bool {
    let Some(state) = &act.tally else {
        return false;
    };
    let Ok(id) = act.plan.id() else {
        return false;
    };
    !state.bindings.is_empty()
        && state.bindings.len() <= super::tally_private::MAX_BINDINGS
        && state.bindings.iter().all(|binding| {
            supply.windows.get(&binding.header).is_some_and(|window| {
                !window.retired
                    && window.activated.is_some()
                    && window.allocation == binding.allocation
            }) && allocations
                .windows
                .get(&binding.allocation)
                .is_some_and(|window| {
                    window.claimed_by(super::nonce_windows::Claim {
                        mask: binding.mask,
                        owner: act.plan.manifest,
                        transcript: id,
                    })
                })
        })
}

#[cfg(feature = "experimental-tally")]
impl TallyPrivateRead {
    pub fn policy_allowed(&self, id: [u8; 32]) -> bool {
        self.current_policy.is_none_or(|current| current == id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    WorkClosed,
    Binding,
    Closed,
    Complete,
}

/// Exact durable review checks shared with preparation/persistence paths.
/// Historical recovered or released evidence cannot grant new private entry.
pub fn check_exact(
    act: &Act,
    work_closed: bool,
    authorization: Option<&ExactAuthorization>,
) -> Result<(), Refusal> {
    if work_closed {
        return Err(Refusal::WorkClosed);
    }
    let auth = authorization.ok_or(Refusal::Binding)?;
    if auth.txid.to_byte_array() != act.txid
        || auth.recovered
        || auth.state == LatchState::Released
        || auth.baseline_commitment != act.authority.baseline
        || auth.review_commitment != act.authority.review
        || auth.incarnation != act.authority.incarnation
    {
        return Err(Refusal::Binding);
    }
    Ok(())
}

impl SigningRead {
    /// Preserves the native gate's refusal order. Success establishes only
    /// durable eligibility; the caller must still check current chain/live
    /// authority and the exact one-use Entering receipt where applicable.
    pub fn check(&self, act: &Act) -> Result<(), Refusal> {
        if self.txid.to_byte_array() != act.txid {
            return Err(Refusal::Binding);
        }
        check_exact(act, self.work_closed, self.authorization.as_ref())?;
        let state = self.lifecycle.as_ref().ok_or(Refusal::Closed)?;
        if state.txid != self.txid {
            return Err(Refusal::Binding);
        }
        if state.quorum_complete || self.payment_complete {
            return Err(Refusal::Complete);
        }
        if !state.permits_dispatch() || state.chain_suppressed {
            return Err(Refusal::Closed);
        }
        Ok(())
    }
}
