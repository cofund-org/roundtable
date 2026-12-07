//! Truthful projection: approval, prepared nonces, a saved signature and relay
//! acknowledgement are distinct facts, never inferred from one another.
use super::{Member, SpendError};
use bitcoin::Txid;

/// Current local action or dependency for fixed signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Musig2State {
    /// The exact payment has not been locally approved.
    NeedsApproval,
    /// Local signing data has not yet been prepared.
    Preparing,
    /// More verified public nonce vectors are needed.
    WaitingForNonces,
    /// More verified partial signature vectors are needed.
    WaitingForSignatures,
    /// An independently verified witness is available.
    Complete,
    /// The latest chain observation is unavailable or too old.
    NeedsChainRefresh,
    /// The device's protected nonce marker could not answer the last signing pass.
    NeedsUnlock,
    /// An explicit resume is needed before further handoffs.
    Paused,
    /// The app's proposal lifecycle has ended; historical signatures still exist.
    Closed,
    /// Local storage cannot reserve or recover the required evidence.
    ResourceUnavailable,
    /// Completion is known but its verified witness bytes are unavailable.
    CompletionUnavailable,
    /// This payment's own work failed on this device; other payments continue.
    LocalFault,
}
impl Musig2State {
    /// Stable projection code; display copy belongs to the application.
    pub fn code(self) -> &'static str {
        match self {
            Self::NeedsApproval => "needs_approval",
            Self::Preparing => "preparing",
            Self::WaitingForNonces => "waiting_for_nonces",
            Self::WaitingForSignatures => "waiting_for_signatures",
            Self::Complete => "complete",
            Self::NeedsChainRefresh => "needs_chain_refresh",
            Self::NeedsUnlock => "needs_unlock",
            Self::Paused => "paused",
            Self::Closed => "closed",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::CompletionUnavailable => "completion_unavailable",
            Self::LocalFault => "local_fault",
        }
    }
}
/// Durable and observed facts for one exact payment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Musig2Status {
    /// Current action/dependency.
    pub state: Musig2State,
    /// Exact local approval survives ordinary restart.
    pub approved: bool,
    /// A fixed local signing plan or saved signature is journal-owned.
    pub prepared: bool,
    /// A complete local partial vector was saved, independently of publication.
    pub signature_saved: bool,
    /// The signature has a pending delivery obligation.
    pub signature_queued: bool,
    /// At least one relay acknowledged the signature; not proof of peer receipt.
    pub signature_accepted: bool,
}
impl Member {
    /// Read locally derived progress without generating nonces or doing network work.
    pub fn musig2_status(&self, txid: &Txid) -> Result<Option<Musig2Status>, SpendError> {
        if self.musig2_policy().is_none() || self.ledger.motion(txid)?.is_none() {
            return Ok(None);
        }
        let view = self.fixed_view(txid)?;
        let state = match view.state {
            "closed" => Musig2State::Closed,
            "completion_unavailable" => Musig2State::CompletionUnavailable,
            "complete" => Musig2State::Complete,
            "paused" => Musig2State::Paused,
            "needs_approval" => Musig2State::NeedsApproval,
            "needs_chain_refresh" => Musig2State::NeedsChainRefresh,
            "needs_unlock" => Musig2State::NeedsUnlock,
            "resource_unavailable" => Musig2State::ResourceUnavailable,
            "local_fault" => Musig2State::LocalFault,
            "waiting_for_nonces" => Musig2State::WaitingForNonces,
            "waiting_for_signatures" => Musig2State::WaitingForSignatures,
            _ => Musig2State::Preparing,
        };
        Ok(Some(Musig2Status {
            state,
            approved: view.approved,
            prepared: view.prepared,
            signature_saved: view.signature_saved,
            signature_queued: view.signature_queued,
            signature_accepted: view.signature_accepted,
        }))
    }
}
