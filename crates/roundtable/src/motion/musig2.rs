//! Admit an unsigned Taproot key-path PSBT against a MuSig2 policy.

use super::{key_path, HeldKeyPath};
use bitcoin::Txid;
use roundtable_core::spend_verification::script::musig2::RangedMusig2;

use crate::motion::merge::MergeRefusal;
use crate::table::seams::WalletView;

/// Resolve coins locally and require each input to be this table's key-path.
pub fn hold(
    policy: &RangedMusig2,
    wallet: &impl WalletView,
    psbt_bytes: &[u8],
    claimed_txid: &Txid,
) -> Result<HeldKeyPath, MergeRefusal> {
    key_path::admit(
        wallet,
        psbt_bytes,
        claimed_txid,
        |chain, index| policy.script_pubkey(chain, index),
        |chain, index| policy.internal_key(chain, index),
        |psbt, evidence, positions| {
            policy.review_payment_with_output_positions(psbt, evidence, positions)
        },
    )
}
