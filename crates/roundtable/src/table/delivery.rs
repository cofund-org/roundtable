//! Verified progress for the negotiated formation participant.
/// Outcome delivery is independent of wallet certification and usability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryPhase {
    /// Other seats' durable receipts are still absent.
    Collecting,
    /// No further formation transport work is permitted.
    Stopped,
}

/// UI facts derived from retained state, never from relay acknowledgments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FormationDeliverySnapshot {
    /// Full transferable certificate is present locally.
    pub replay_evidence_complete: bool,
    /// Authenticated success receipt count.
    pub received: usize,
    /// Expected N, including the founder.
    pub total: usize,
    /// Local member receipt is saved.
    pub local_receipt: bool,
    /// Absent until local certification.
    pub phase: Option<DeliveryPhase>,
    /// Independent original/local-receipt send eligibility.
    pub service_eligible: bool,
    /// Original, nonrenewing eligibility deadline.
    pub service_deadline: Option<u64>,
    /// An unresolved local send can be deliberately retried.
    pub retry_available: bool,
    /// Next delivery action while execution already exists.
    pub next_wake: Option<u64>,
    /// A local oversized roster stopped formation.
    pub unsupported_size: bool,
    /// Useful bounded original artifact count.
    pub retained_artifacts: usize,
    /// Monotonic formation artifact repair generations.
    pub repair_generation: u64,
    /// Generations that every configured target acknowledged.
    pub repair_acknowledged: u64,
}
