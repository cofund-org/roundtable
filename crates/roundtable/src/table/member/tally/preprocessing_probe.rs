//! Public, read-only setup evidence for native preprocessing qualification.
//! These snapshots never assert fresh relay coverage or grant signing authority.
use super::*;
use crate::motion::tally_nonce::Header;
use bitcoin::hashes::sha256;

impl Member {
    /// Allocation watermark for native crash/recovery comparisons. Reading it
    /// cannot allocate, refresh history, or authorize signing.
    pub fn tally_test_allocation_generation(&self) -> Result<u64, SpendError> {
        self.ensure_usable()?;
        Ok(self.ledger.nonce_windows()?.last_generation)
    }

    /// Protected unresolved retirement headers, observed after native receipts.
    /// This has no maintenance, acceptance, allocation or signing side effect.
    pub fn tally_test_notice_headers(&self) -> Result<Vec<[u8; 32]>, SpendError> {
        self.ensure_usable()?;
        Ok(self
            .ledger
            .tally_supply()?
            .notices
            .keys()
            .copied()
            .collect())
    }

    /// Exact owed notice ciphertexts for discrete native restart comparisons.
    /// Uses the original ledger, not a reopened connection or mutable fixture SQL.
    pub fn tally_test_notice_wraps(
        &self,
    ) -> Result<Vec<crate::store::orderings::OwedWrap>, SpendError> {
        self.ensure_usable()?;
        Ok(self.ledger.owed_tally_notices()?)
    }

    /// Detached resident publication metadata for native pressure tests. Reads
    /// no database, changes no attempt and grants no send or signing authority.
    /// Attempts distinguish actual InFlight states from merely queued work.
    pub fn tally_test_publication_residency(
        &self,
    ) -> (usize, usize, Vec<crate::socket::outbox::PublicationUpdate>) {
        let outbox = self.courier.outbox();
        let mut attempts = Vec::new();
        let mut bytes = 0;
        for row in outbox.rows() {
            bytes += row.event.len();
            for relay in 0..self.relays.len() {
                if let Some(state) = row.attempt_state(relay) {
                    attempts.push(crate::socket::outbox::PublicationUpdate {
                        event_id: row.event_id,
                        relay: relay as u8,
                        state,
                    });
                }
            }
        }
        (outbox.len(), bytes, attempts)
    }

    /// Read at most 64 named events' persisted attempt states through the
    /// original ledger. Native tests must settle outstanding receipts first;
    /// this observation neither commits F3 nor changes the in-memory courier.
    pub fn tally_test_persisted_publications(
        &self,
        ids: &[[u8; 32]],
    ) -> Result<Vec<crate::socket::outbox::PublicationUpdate>, SpendError> {
        Ok(self.ledger.publication_updates_for(ids)?)
    }

    /// Activated, unretired local public offers for one proposer, with their
    /// exact serialized-body digest. This is not publication/readback evidence.
    pub fn tally_test_owned_preprocessing(
        &self,
        proposer: u8,
    ) -> Result<Vec<(Header, [u8; 32])>, SpendError> {
        self.ensure_usable()?;
        let mut result = Vec::new();
        for window in self.ledger.tally_supply()?.windows.values() {
            if window.activated.is_none() || window.retired {
                continue;
            }
            let offer = window.decoded().map_err(|_| SpendError::Signing)?;
            if offer.header.owner == self.identity.my_slot && offer.header.proposer == proposer {
                result.push((
                    offer.header,
                    sha256::Hash::hash(&window.offer).to_byte_array(),
                ));
            }
        }
        Ok(result)
    }

    /// Exact offer bodies retained in the local proposer's authenticated peer
    /// inventory, with positive checkpoint coverage in that cache. This is only
    /// setup evidence; selection still requires current chain and peer proofs.
    pub fn tally_test_received_preprocessing(&self) -> Result<Vec<(Header, [u8; 32])>, SpendError> {
        self.ensure_usable()?;
        let state = self.tally.as_ref().ok_or(SpendError::NotFormed)?;
        let proposer = self.identity.my_slot;
        let mut result = Vec::new();
        for owner in 0..state.policy.roster.len() as u8 {
            if owner == proposer {
                continue;
            }
            let offers = self.ledger.tally_test_peer_preprocessing(
                &state.policy,
                &self.stream,
                owner,
                proposer,
            )?;
            for offer in offers {
                let body = offer.encode().map_err(|_| SpendError::Signing)?;
                result.push((offer.header, sha256::Hash::hash(&body).to_byte_array()));
            }
        }
        Ok(result)
    }
    /// All retained offer/head header references for one authenticated owner.
    /// Includes inactive cached offers; this is not a count of usable supply.
    pub fn tally_test_inventory_headers(&self, owner: u8) -> Result<Vec<[u8; 32]>, SpendError> {
        self.ensure_usable()?;
        let policy = self.ledger.tally_policy()?.ok_or(SpendError::NotFormed)?;
        if usize::from(owner) >= policy.roster.len() {
            return Err(SpendError::InvalidPayment);
        }
        Ok(self.ledger.tally_inventory_headers(&policy, &self.stream, owner)?.into_iter().collect())
    }

    /// Whether the exact outer event has crossed normal durable receive
    /// accounting. Relay OK alone is not wallet intake; this never admits it.
    pub fn tally_test_received_outer(&self, event: [u8; 32]) -> Result<bool, SpendError> {
        self.ensure_usable()?;
        Ok(self.ledger.seen(&event)?)
    }

    /// Attempted relay read requests belonging to this runtime, including
    /// failed sends. No contents, authority or durable state are exposed.
    /// Saturation refuses a complete observation; reopening starts a different
    /// runtime and must not be compared as if this count were persistent.
    pub fn tally_test_runtime_read_requests(&self) -> Option<u64> {
        self.runtime.test_request_count()
    }

    /// Exact public offer bodies in the current read-only selection. This
    /// does not discover peers, bind a manifest, save consent or enter signing.
    pub fn tally_test_selected_preprocessing(
        &self,
        wallet: &impl crate::table::seams::WalletView,
        txid: &bitcoin::Txid,
    ) -> Result<Vec<(Header, [u8; 32])>, SpendError> {
        self.ensure_usable()?;
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let context = self.fixed_context(wallet, &stored.psbt, self.identity.my_slot)?;
        let plan = self.tally_inspect_proposer_plan(&context, &stored)?;
        let manifest = crate::motion::sign_protocol::Manifest::decode(
            &plan.encode().map_err(|_| SpendError::InvalidPayment)?
        ).map_err(|_| SpendError::InvalidPayment)?;
        manifest.offers.into_iter().map(|offer| {
            let crate::motion::sign_protocol::ManifestOffer::Tally(offer) = offer else {
                return Err(SpendError::InvalidPayment);
            };
            let encoded = offer.encode().map_err(|_| SpendError::InvalidPayment)?;
            Ok((offer.header, sha256::Hash::hash(&encoded).to_byte_array()))
        }).collect()
    }

    /// Read authenticated retained checkpoint facts for native recovery tests.
    /// This does not refresh an audit, alter history, or grant private authority.
    pub fn tally_test_checkpoint_heads(
        &self,
        owner: u8,
    ) -> Result<Vec<crate::motion::tally_checkpoint::Checkpoint>, SpendError> {
        self.ensure_usable()?;
        let policy = self.ledger.tally_policy()?.ok_or(SpendError::NotFormed)?;
        let (_, heads) = self
            .ledger
            .tally_session_heads(&policy, &self.stream, owner)?;
        Ok(heads.into_iter().map(|h| h.checkpoint().clone()).collect())
    }

    /// The exact locally retained original head, without a freshness assertion.
    pub fn tally_test_own_checkpoint(
        &self,
    ) -> Result<Option<crate::motion::tally_checkpoint::Checkpoint>, SpendError> {
        self.ensure_usable()?;
        let policy = self.ledger.tally_policy()?.ok_or(SpendError::NotFormed)?;
        let scope = (
            policy.id().map_err(|_| SpendError::Signing)?,
            policy.roster[self.identity.my_slot as usize].0,
        );
        let slot = self.ledger.tally_checkpoint_slot(scope)?;
        slot.latest()
            .map_err(|_| SpendError::Signing)?
            .map(|head| head.checkpoint().map_err(|_| SpendError::Signing))
            .transpose()
    }
}
