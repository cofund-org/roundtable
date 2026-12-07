//! Candidate creation grants no permission to send. `begin` is the serialized
//! handoff; a returned handle can be consumed once outside the Member lock.
use super::{BroadcastHandoff, Member, SpendError};
use crate::elapsed::Instant;
use crate::motion::nonce_window::Scheme;
use crate::table::seams::{ChainView, WalletView};
use bitcoin::{Transaction, Txid};
use std::time::Duration;

/// A candidate binds the exact transaction, including its verified witness.
/// It grants no permission to send and is consumed at handoff.
pub(super) struct Candidate {
    transaction: Transaction,
    scheme: Scheme,
    history: [u8; 32],
    generation: u64,
    pause_generation: u64,
    prepared: Instant,
}

impl Candidate {
    fn expired(&self) -> bool {
        self.prepared
            .elapsed()
            .map_or(true, |elapsed| elapsed >= Duration::from_secs(3))
    }
}

impl Member {
    pub(super) fn prepare_threshold_dispatch(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        scheme: Scheme,
        txid: &Txid,
        now: u64,
    ) -> Result<Option<Candidate>, SpendError> {
        if self.plane != crate::crypto::stream::Plane::Table
            || self.fixed_backend_scheme()? != scheme
        {
            return Err(SpendError::NotFormed);
        }
        self.ensure_usable()?;
        let now = now.max(self.runtime.now_unix());
        let state = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !state.permits_dispatch() || state.chain_suppressed {
            return Ok(None);
        }
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        if stored
            .broadcast_attempted_at
            .is_some_and(|at| now < at.saturating_add(30))
        {
            return Ok(None);
        }
        let held = match scheme {
            Scheme::Musig2 => self.musig2_hold(wallet, &stored.psbt, txid)?,
            Scheme::Frost => self.frost_hold(wallet, &stored.psbt, txid)?,
        };
        if !held.complete() {
            return Ok(None);
        }
        let transaction = Self::extract_musig2_tx(&held.psbt)?;
        held.verify_final_transaction(&transaction)
            .map_err(super::spending::map_merge)?;
        if !self.fixed_completion_matches(wallet, txid, &held.psbt)? {
            return Ok(None);
        }
        let inputs = held
            .evidence
            .iter()
            .map(|e| e.outpoint())
            .collect::<Vec<_>>();
        self.observe_proposal_chain(txid, &inputs, chain)?;
        let observed = chain.observe_inputs(txid, &inputs);
        let state = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if !observed.permits_signed_submission(txid)
            || !chain.inputs_submittable(txid, &inputs)
            || !state.permits_dispatch()
            || state.chain_suppressed
        {
            return Ok(None);
        }
        Ok(Some(Candidate {
            transaction,
            scheme,
            history: self.ledger.history_identity(),
            generation: state.generation,
            pause_generation: state.dispatch_pause_generation,
            prepared: Instant::now().map_err(|_| crate::store::LedgerError::Io)?,
        }))
    }

    /// Re-observe the chain and the wallet under the member lock. Only the
    /// transaction verified in this second pass can become a durable handoff.
    pub(super) fn begin_threshold_dispatch(
        &mut self,
        wallet: &impl WalletView,
        chain: &impl ChainView,
        candidate: Candidate,
        now: u64,
    ) -> Result<Option<BroadcastHandoff>, SpendError> {
        let current = now.max(self.runtime.now_unix());
        if candidate.history != self.ledger.history_identity() || candidate.expired() {
            return Ok(None);
        }
        let txid = candidate.transaction.compute_txid();
        let Some(fresh) =
            self.prepare_threshold_dispatch(wallet, chain, candidate.scheme, &txid, current)?
        else {
            return Ok(None);
        };
        if fresh.transaction != candidate.transaction
            || fresh.generation != candidate.generation
            || fresh.pause_generation != candidate.pause_generation
            || candidate.expired()
        {
            return Ok(None);
        }
        let ordinal = self.ledger.f4_arm_broadcast(&txid, current)?;
        Ok(Some(BroadcastHandoff::new(fresh.transaction, ordinal)))
    }
}
