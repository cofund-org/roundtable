//! Review an edited payment using exactly the original input set.
use super::{Member, ReviewedPayment, SpendError};
use crate::motion::HeldKeyPath;
use crate::table::seams::{ChainView, WalletView};
use bitcoin::{OutPoint, Txid};
use std::collections::BTreeSet;

impl Member {
    /// Inspect the selected original before building an edited payment. This
    /// performs the same completion and chain checks as final replacement
    /// review. The returned review grants no authority to spend.
    pub fn review_musig2_replacement_parent(
        &self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        parent: &Txid,
    ) -> Result<ReviewedPayment, SpendError> {
        self.formed_musig2()?;
        let stored = self
            .ledger
            .motion(parent)?
            .ok_or(SpendError::NoSuchMotion)?;
        let original = self.musig2_hold(wallet, &stored.psbt, parent)?;
        self.check_replacement_parent(chain, parent, &original)?;
        self.review_musig2_from_held(parent, &original)
    }

    fn check_replacement_parent(
        &self,
        chain: &impl ChainView,
        parent: &Txid,
        original: &HeldKeyPath,
    ) -> Result<(), SpendError> {
        if original.complete()
            || self
                .ledger
                .fixed_payment(parent)?
                .is_some_and(|p| p.completion.is_some())
        {
            return Err(SpendError::SigningUnnecessary);
        }
        let inputs = original
            .evidence
            .iter()
            .map(|e| e.outpoint())
            .collect::<Vec<_>>();
        if inputs.is_empty() || inputs.iter().collect::<BTreeSet<_>>().len() != inputs.len() {
            return Err(SpendError::InvalidPayment);
        }
        check_replacement_inputs(chain, parent, &inputs)
    }

    /// Review an explicitly edited replacement using exactly the original input
    /// set. It receives its own configuration-bound identity and exact review.
    /// Existing signatures never authorize the edited transaction.
    pub fn review_musig2_replacement(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        parent: &Txid,
        psbt: &[u8],
        memo: &str,
        now: u64,
    ) -> Result<ReviewedPayment, SpendError> {
        self.formed_musig2()?;
        let old = self
            .ledger
            .motion(parent)?
            .ok_or(SpendError::NoSuchMotion)?;
        self.ledger
            .current_configuration_id()?
            .ok_or(SpendError::InvalidPayment)?;
        let parsed = bitcoin::Psbt::deserialize(psbt).map_err(|_| SpendError::InvalidPayment)?;
        let txid = parsed.unsigned_tx.compute_txid();
        if txid == *parent {
            return Err(SpendError::ReviewChanged);
        }
        let held = self.musig2_hold(wallet, psbt, &txid)?;
        let original = self.musig2_hold(wallet, &old.psbt, parent)?;
        let inputs = held
            .evidence
            .iter()
            .map(|e| e.outpoint())
            .collect::<BTreeSet<_>>();
        let original_inputs = original
            .evidence
            .iter()
            .map(|e| e.outpoint())
            .collect::<BTreeSet<_>>();
        if inputs.is_empty() || inputs.len() != held.evidence.len() || inputs != original_inputs {
            return Err(SpendError::InvalidPayment);
        }
        self.check_replacement_parent(chain, parent, &original)?;
        self.prepare_musig2_payment(wallet, psbt, memo, None, now)
    }
}

/// Require a fresh observation of the selected original and all its unspent
/// inputs. Native preparation repeats this read immediately before recording
/// invocation and saving the wallet candidate. It grants no signing authority.
pub fn check_replacement_inputs(
    chain: &impl ChainView,
    parent: &Txid,
    inputs: &[OutPoint],
) -> Result<(), SpendError> {
    let observation = chain.observe_inputs(parent, inputs);
    if !observation.is_fresh {
        return Err(SpendError::StaleChain);
    }
    if inputs.is_empty()
        || observation.confirmations > 0
        || observation.spender.is_some()
        || observation.spender_confirmations.is_some()
        || !chain.inputs_actionable(inputs)
    {
        return Err(SpendError::InputsUnavailable);
    }
    Ok(())
}
