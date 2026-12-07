//! Public formation status projected from authenticated negotiation evidence.

/// Progress of the local participant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wave {
    /// The founder has created the table; invitations are out.
    Created,
    /// Some seats are claimed and some are not.
    Joining {
        /// Seats filled so far.
        claimed: usize,
        /// Seats there are.
        seats: usize,
    },
    /// Every seat is claimed and the roster has gone out.
    Approving {
        /// Approvals held, including the founder's.
        approvals: usize,
        /// Approvals needed.
        members: usize,
    },
    /// N approvals stand over one byte-identical draft.
    Formed,
    /// A verified invitation holder canceled this exact attempt before certification.
    Cancelled {
        /// Rejected invitation seat.
        slot: u8,
    },
    /// This wallet has seen something it cannot reconcile.
    Inconsistent,
}

/// The current roster decision and display state. Private operations also require
/// local admission, an installed wallet policy and a usable protected store.
#[derive(Clone, Debug)]
pub struct Formation {
    wave: Wave,
    draft: Option<[u8; 32]>,
}

impl Formation {
    pub(crate) fn new(members: usize) -> Self {
        Self::observed(members, 0, None, 0)
    }
    pub(crate) fn observed(
        members: usize,
        claimed: usize,
        draft: Option<[u8; 32]>,
        approvals: usize,
    ) -> Self {
        assert!(members >= 2, "a table needs at least two members");
        let wave = if draft.is_some() {
            if approvals == members {
                Wave::Formed
            } else {
                Wave::Approving { approvals, members }
            }
        } else if claimed == 0 {
            Wave::Created
        } else {
            Wave::Joining {
                claimed,
                seats: members - 1,
            }
        };
        Self { wave, draft }
    }
    pub(crate) fn conflict(&mut self) {
        self.wave = Wave::Inconsistent;
    }
    pub(crate) fn cancel(&mut self, slot: u8) {
        self.wave = Wave::Cancelled { slot };
    }

    /// Current authenticated setup progress.
    pub fn wave(&self) -> Wave {
        self.wave
    }
    /// Whether the participant has a refusal or conflicting evidence.
    pub fn is_stopped(&self) -> bool {
        matches!(self.wave, Wave::Inconsistent | Wave::Cancelled { .. })
    }
    /// Candidate configuration selected by the participant.
    pub fn draft(&self) -> Option<[u8; 32]> {
        self.draft
    }
    /// Whether this roster has unanimous approval.
    pub fn may_show_address(&self) -> bool {
        self.wave == Wave::Formed
    }
}
