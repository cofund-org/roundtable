//! Shared portable values; native persistence/authority stays at the caller.
pub(crate) use roundtable_core::store::tally_checkpoints::*;

/// The native writer supplies the already authenticated original seal.
pub(crate) fn head_from_original(
    original: &crate::envelope::tally::Original,
    reference: super::blob_format::BlobRef,
) -> Result<Head, crate::motion::tally_codec::Error> {
    Head::from_parts(original.id(), original.checkpoint(), reference)
}
#[cfg(test)]
#[path = "tally_checkpoint_tests.rs"]
mod tests;
