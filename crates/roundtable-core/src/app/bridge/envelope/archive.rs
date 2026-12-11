//! Archive receipts are facts; file labels resolve only in a live host registry.
use crate::app::observations::Snapshot;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ArchiveAction {
    WriteInvitation { seat: u8 },
    ExportRecovery,
    VerifyRecovery,
    MatchRecovery,
    /// A Post-quantum table's watch-only export (`RTBLPQW1`): it reveals every address of
    /// the table, so it is written only after the user acknowledged that warning.
    ExportWatchOnly { acknowledged_warning: bool },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ArchiveResult {
    Saved,
    Verified { snapshot: Box<Snapshot> },
    Matched { sha256: String },
}
impl ArchiveAction {
    pub(super) fn matches(&self, result: &ArchiveResult) -> bool {
        matches!(
            (self, result),
            (
                Self::WriteInvitation { .. } | Self::ExportRecovery | Self::ExportWatchOnly { .. },
                ArchiveResult::Saved
            ) | (Self::VerifyRecovery, ArchiveResult::Verified { .. })
                | (Self::MatchRecovery, ArchiveResult::Matched { .. })
        )
    }
}

#[cfg(test)]
mod tests;
