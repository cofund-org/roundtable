//! Bind the local account key to each branch of the agreed script descriptor.
use crate::wallet::{BrowserError, BrowserWallet, Connection};
use bdk_wallet::bitcoin::bip32::{Xpriv, Xpub};
use bdk_wallet::miniscript::descriptor::{
    DescriptorPublicKey, DescriptorSecretKey, DescriptorXKey, KeyMap,
};
use bdk_wallet::miniscript::ForEachKey;
use bdk_wallet::{KeychainKind, PersistedWallet};

pub(in crate::wallet) fn attach_script_signer(
    wallet: &mut PersistedWallet<Connection>,
    encoded: &[u8; 78],
) -> Result<(), BrowserError> {
    let mut account = Xpriv::decode(encoded).map_err(BrowserError::signing)?;
    let public = Xpub::from_priv(wallet.secp_ctx(), &account);
    let keymaps = [KeychainKind::External, KeychainKind::Internal].map(|branch| {
        let mut matches = Vec::new();
        wallet.public_descriptor(branch).for_each_key(|key| {
            if let DescriptorPublicKey::XPub(key) = key {
                if key.xkey == public {
                    matches.push(key.clone());
                }
            }
            true
        });
        let [key] = matches.as_slice() else {
            return Err(BrowserError::signing(
                "local signing account must appear exactly once in each descriptor",
            ));
        };
        let secret = DescriptorSecretKey::XPrv(DescriptorXKey {
            origin: key.origin.clone(),
            xkey: account,
            derivation_path: key.derivation_path.clone(),
            wildcard: key.wildcard,
        });
        let projected = secret
            .to_public(wallet.secp_ctx())
            .map_err(BrowserError::signing)?;
        if projected != DescriptorPublicKey::XPub(key.clone()) {
            return Err(BrowserError::signing(
                "local signing key does not reproduce its agreed descriptor key",
            ));
        }
        Ok((branch, KeyMap::from([(projected, secret)])))
    });
    account.private_key.non_secure_erase();
    let [external, internal] = keymaps;
    wallet.set_keymaps([external?, internal?]);
    Ok(())
}

use roundtable::table::member::{ReviewedScriptSpend, SpendError};
use roundtable_core::spend_verification::script::Keychain;

impl BrowserWallet {
    /// Sign the PSBT the coordinator has durably authorized. Only the assigned
    /// ECDSA cells can cross this boundary back into the retained proposal.
    pub(in crate::wallet) fn sign_reviewed_script(
        &self,
        request: &ReviewedScriptSpend<'_>,
        expected_slot: u8,
    ) -> Result<Vec<bitcoin::ecdsa::Signature>, SpendError> {
        let runtime = self.lock().map_err(|_| SpendError::Signing)?;
        let wallet = &runtime.wallet;
        if runtime.watch.wallet_id != request.wallet_id
            || request.slot != expected_slot
            || request.psbt.unsigned_tx.compute_txid() != request.review.txid()
            || request.inputs.len() != request.psbt.inputs.len()
        {
            return Err(SpendError::ReviewChanged);
        }
        let mut account = Xpriv::decode(
            runtime
                .watch
                .signer
                .as_ref()
                .ok_or(SpendError::Signing)?
                .as_ref(),
        )
        .map_err(|_| SpendError::Signing)?;
        let local = Xpub::from_priv(wallet.secp_ctx(), &account);
        account.private_key.non_secure_erase();
        if local != request.account {
            return Err(SpendError::Signing);
        }

        for assignment in request.inputs {
            let task = &assignment.task;
            let local = wallet
                .get_utxo(task.outpoint())
                .ok_or(SpendError::UnknownInput)?;
            let index = task.input_index() as usize;
            let keychain = match task.keychain() {
                Keychain::External => KeychainKind::External,
                Keychain::Internal => KeychainKind::Internal,
            };
            if local.is_spent
                || &local.txout != task.txout()
                || local.keychain != keychain
                || local.derivation_index != task.derivation_index()
                || request
                    .psbt
                    .unsigned_tx
                    .input
                    .get(index)
                    .map(|i| i.previous_output)
                    != Some(local.outpoint)
            {
                return Err(SpendError::InputsUnavailable);
            }
        }
        let options = bdk_wallet::SignOptions {
            try_finalize: false,
            trust_witness_utxo: true,
            ..Default::default()
        };
        // Run BDK's public descriptor enrichment with an empty signer list. Its
        // exact additions are the allowlist for this wallet and this PSBT.
        let mut enriched = request.psbt.clone();
        wallet
            .sign_with_signers(&mut enriched, &[], options.clone())
            .map_err(|_| SpendError::Signing)?;
        let mut signed = request.psbt.clone();
        wallet
            .sign(&mut signed, options)
            .map_err(|_| SpendError::Signing)?;
        let mut signatures = Vec::with_capacity(request.inputs.len());
        for (i, assignment) in request.inputs.iter().enumerate() {
            let input = signed.inputs.get_mut(i).ok_or(SpendError::Signing)?;
            let base = &request.psbt.inputs[i];
            let signature = input
                .partial_sigs
                .get(&assignment.key)
                .copied()
                .ok_or(SpendError::Signing)?;
            signatures.push(signature);
            if !base.partial_sigs.contains_key(&assignment.key) {
                input.partial_sigs.remove(&assignment.key);
            }
            if *input != enriched.inputs[i] {
                return Err(SpendError::ReviewChanged);
            }
            // BDK may fill descriptor origins and scripts for owned inputs/outputs.
            // All pre-existing values must survive exactly.
            input
                .bip32_derivation
                .retain(|key, _| base.bip32_derivation.contains_key(key));
            if base.witness_script.is_none()
                && input.witness_script.as_ref() == Some(assignment.task.witness_script())
            {
                input.witness_script = None;
            }
        }
        if signed.outputs != enriched.outputs {
            return Err(SpendError::ReviewChanged);
        }
        for (output, base) in signed.outputs.iter_mut().zip(&request.psbt.outputs) {
            output
                .bip32_derivation
                .retain(|key, _| base.bip32_derivation.contains_key(key));
            if base.witness_script.is_none() {
                output.witness_script = None;
            }
        }
        if signed != *request.psbt {
            return Err(SpendError::ReviewChanged);
        }
        Ok(signatures)
    }
}
