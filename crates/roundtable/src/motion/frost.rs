//! Admit an unsigned Taproot key-path PSBT against a FROST policy.

use super::{key_path, HeldKeyPath};
use bitcoin::Txid;
use roundtable_core::spend_verification::script::frost::RangedFrost;
use roundtable_core::spend_verification::script::wsh::PsbtError;

use crate::motion::merge::MergeRefusal;
use crate::table::seams::WalletView;

/// Resolve coins locally and require each input to be this table's key-path.
pub fn hold(
    policy: &RangedFrost,
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
) -> Result<HeldKeyPath, MergeRefusal> {
    if psbt_bytes.len() > 16_384 {
        return Err(MergeRefusal::NotOurs(PsbtError::MalformedPsbt));
    }
    key_path::admit(
        wallet,
        psbt_bytes,
        claimed_txid,
        |chain, index| policy.script_pubkey(chain, index),
        |chain, index| policy.internal_key(chain, index),
        |psbt, evidence, positions| policy.review_payment(psbt, evidence, positions),
    )
}
