//! Frozen refusal ownership transfer; SQL preparation precedes the protected fence.
use super::*;
use crate::store::orderings::negotiation::{PendingCarrier, RecoveryRow, TransferRecord};
use bitcoin::hashes::{sha256, Hash};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    source: Id,
    target: Id,
    target_history: Id,
    setup: Id,
    seat: u8,
    #[serde(with = "snapshot_bytes")]
    snapshot: Vec<u8>,
    pending: Vec<PendingCarrier>,
    recovery: Vec<RecoveryRow>,
}

fn digest(raw: &[u8]) -> Id {
    sha256::Hash::hash(raw).to_byte_array()
}
impl Manifest {
    fn decode(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() > 24 * 1024 * 1024 {
            return Err(Error::Bounds);
        }
        let manifest: Self = serde_json::from_slice(raw).map_err(|_| Error::Storage)?;
        if manifest.version != 1
            || manifest.snapshot.len() > 8 * 1024 * 1024
            || manifest.pending.len() > 2
            || manifest.recovery.len() > 16
            || serde_json::to_vec(&manifest).ok().as_deref() != Some(raw)
        {
            return Err(Error::Storage);
        }
        Ok(manifest)
    }
    fn transfer_id(&self, raw: &[u8]) -> Id {
        let mut bytes = b"Roundtable/Negotiation/Transfer/v1".to_vec();
        bytes.extend(self.source);
        bytes.extend(self.target);
        bytes.extend(digest(raw));
        digest(&bytes)
    }
    fn state(&self) -> Result<Snapshot, Error> {
        let state: Snapshot = serde_json::from_slice(&self.snapshot).map_err(|_| Error::Storage)?;
        if state.retired
            || state.handoff.is_some()
            || state.refusal_coordination.is_none()
            || !state.permits_refusal_owner()?
            || state.wires()?.iter().any(|w| w.archive_only())
            || state.intent()?.intent()?.id() != self.setup
            || state.seat != self.seat
            || state.raw_bytes() > RAW_LIMIT
        {
            return Err(Error::Decision);
        }
        Ok(state)
    }
}
impl Session {
    /// Prepared disables delivery even if a crash preceded the journal append.
    /// A legacy fence without a manifest remains retired but cannot be exported.
    pub(super) fn resume_refusal_transfer(&mut self, ledger: &mut Ledger) -> Result<(), Error> {
        let Some(record) = ledger.negotiation_transfer().map_err(|_| Error::Storage)? else {
            return Ok(());
        };
        self.transfer_pending = true;
        let manifest = Manifest::decode(&record.payload)?;
        manifest.state()?;
        if manifest.source != ledger.history_identity()
            || manifest.setup != self.intent()?.intent()?.id()
            || manifest.seat != self.seat()
            || manifest.target != record.target
            || manifest.transfer_id(&record.payload) != record.id
        {
            return Err(Error::Storage);
        }
        ledger
            .fence_negotiation_handoff(manifest.setup, manifest.seat, record.target)
            .map_err(|_| Error::Storage)?;
        if record.state == 0 {
            ledger
                .advance_negotiation_transfer(record.id, 1)
                .map_err(|_| Error::Storage)?;
        }
        Ok(())
    }
    fn prepare_refusal_transfer(
        &mut self,
        ledger: &mut Ledger,
        target: Id,
        target_history: Id,
        coordination: SecretKey,
        now: u64,
    ) -> Result<TransferRecord, Error> {
        let setup = self.intent()?.intent()?.id();
        if !self.state.permits_refusal_owner()?
            || self.state.wires()?.iter().any(|w| w.archive_only())
            || self.state.handoff.is_some_and(|old| old != target)
        {
            return Err(Error::Decision);
        }
        let record =
            if let Some(record) = ledger.negotiation_transfer().map_err(|_| Error::Storage)? {
                let manifest = Manifest::decode(&record.payload)?;
                if manifest.target != target
                    || manifest.target_history != target_history
                    || manifest.source != ledger.history_identity()
                    || manifest.setup != setup
                    || manifest.seat != self.seat()
                    || manifest.transfer_id(&record.payload) != record.id
                {
                    return Err(Error::Storage);
                }
                record
            } else {
                if ledger
                    .negotiation_handoff(setup, self.seat())
                    .map_err(|_| Error::Storage)?
                    .is_some()
                {
                    // Do not invent a charged delivery history for an old incomplete transfer.
                    return Err(Error::Storage);
                }
                let mut capsule = self.state.clone();
                capsule.tick(now);
                capsule.retired = false;
                capsule.handoff = None;
                capsule.refusal_coordination = Some(coordination.secret_bytes());
                capsule.root = None;
                capsule.admission = None;
                capsule.recovery = None;
                let manifest = Manifest {
                    version: 1,
                    source: ledger.history_identity(),
                    target,
                    target_history,
                    setup,
                    seat: self.seat(),
                    snapshot: serde_json::to_vec(&capsule).map_err(|_| Error::Storage)?,
                    pending: self.pending_carriers(ledger)?,
                    recovery: self.recovery_rows(ledger)?,
                };
                let payload = serde_json::to_vec(&manifest).map_err(|_| Error::Storage)?;
                let record = TransferRecord {
                    id: manifest.transfer_id(&payload),
                    target,
                    digest: digest(&payload),
                    state: 0,
                    payload,
                };
                // Fail closed in this owner even if the write result is uncertain.
                self.transfer_pending = true;
                ledger
                    .prepare_negotiation_transfer(&record)
                    .map_err(|_| Error::Storage)?;
                record
            };
        Ok(record)
    }
    pub(crate) fn export_refusal(
        &mut self,
        ledger: &mut Ledger,
        target: Id,
        target_history: Id,
        coordination: SecretKey,
        now: u64,
    ) -> Result<Vec<u8>, Error> {
        let record =
            self.prepare_refusal_transfer(ledger, target, target_history, coordination, now)?;
        self.resume_refusal_transfer(ledger)?;
        let mut source = self.state.clone();
        source.retired = true;
        source.handoff = Some(target);
        self.commit(ledger, source, None)?;
        Ok(record.payload)
    }
    pub(crate) fn import_refusal(
        ledger: &mut Ledger,
        raw: &[u8],
        target: Id,
    ) -> Result<Self, Error> {
        let manifest = Manifest::decode(raw)?;
        if manifest.target != target || manifest.target_history != ledger.history_identity() {
            return Err(Error::Storage);
        }
        let state = manifest.state()?;
        let id = manifest.transfer_id(raw);
        let hash = digest(raw);
        if ledger
            .negotiation_snapshot()
            .map_err(|_| Error::Storage)?
            .is_some()
        {
            let existing = Self::reopen(ledger)?.ok_or(Error::Storage)?;
            if !ledger
                .negotiation_import_matches(id, hash)
                .map_err(|_| Error::Storage)?
                || existing.intent()?.intent()?.id() != manifest.setup
                || existing.seat() != manifest.seat
                || existing.state.refusal_coordination != state.refusal_coordination
            {
                return Err(Error::Storage);
            }
            return Ok(existing);
        }
        if ledger
            .negotiation_import_matches(id, hash)
            .map_err(|_| Error::Storage)?
        {
            // A fully imported owner may have charged newer grants. Missing its
            // snapshot cannot authorize restoring the old transfer budget.
            return Err(Error::Storage);
        }
        let protected = ledger
            .negotiation_decision(manifest.setup, manifest.seat)
            .map_err(|_| Error::Storage)?;
        if protected.is_some() && protected != state.decision {
            return Err(Error::Storage);
        }
        // A crash after the protected decision but before target SQL import
        // resumes only this exact frozen decision and transfer identity.
        let intent = state.intent()?;
        intent.verify(&intent, &[])?;
        let claims = state.claims()?;
        for wire in state.wires()? {
            wire.verify(&intent, &claims)?;
        }
        let decision = state
            .decision
            .as_ref()
            .map(|raw| Wire::decode(raw))
            .transpose()?;
        let mut pending = manifest.pending;
        for carrier in &mut pending {
            if carrier.owner != manifest.source
                || carrier.setup != manifest.setup
                || carrier.seat != manifest.seat
            {
                return Err(Error::Storage);
            }
            carrier.owner = ledger.history_identity();
            carrier.revision = 1;
        }
        let preview = Self {
            original_projection: RefCell::default(),
            state: state.clone(),
            revision: 1,
            transfer_pending: false,
        };
        preview.validate_pending_carriers(ledger.history_identity(), &pending)?;
        // Preserve exact event bytes, grant IDs and Armed/Observed accounting.
        ledger
            .commit_negotiation_with_delivery(
                manifest.setup,
                manifest.seat,
                0,
                &state.stored()?,
                decision.as_ref(),
                crate::store::orderings::negotiation::DeliveryCommit {
                    pending: Some(&pending),
                    recovery: &manifest.recovery,
                    imported: Some((id, hash)),
                },
            )
            .map_err(|_| Error::Storage)?;
        let session = Self::reopen(ledger)?.ok_or(Error::Storage)?;
        session.pending_carriers(ledger)?;
        Ok(session)
    }
    pub(crate) fn confirm_refusal_import(
        &self,
        source: &mut Ledger,
        target: &Ledger,
        raw: &[u8],
    ) -> Result<(), Error> {
        let manifest = Manifest::decode(raw)?;
        let record = source
            .negotiation_transfer()
            .map_err(|_| Error::Storage)?
            .ok_or(Error::Storage)?;
        if record.payload != raw
            || record.state == 0
            || manifest.target_history != target.history_identity()
            || !target
                .negotiation_import_matches(record.id, record.digest)
                .map_err(|_| Error::Storage)?
        {
            return Err(Error::Storage);
        }
        source
            .advance_negotiation_transfer(record.id, 2)
            .map_err(|_| Error::Storage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::member::{OsEntropy, SealKey};
    use crate::table::negotiation::participant::test_support::*;

    #[test]
    fn prepared_before_fence_resumes_same_import_and_preserves_spent_carrier() {
        let at = 1_800_430_000;
        let source_layout = layout("delivery-transfer-source");
        let target_layout = layout("delivery-transfer-target");
        let mut source =
            Participant::found(&source_layout, setup(), key(77), account(78), at).unwrap();
        let channels = source.session.channels().unwrap();
        let signer = SealKey::from_secret(source.coordination);
        source
            .session
            .reserve_carrier(
                &mut source.ledger,
                Some(&source.coordination),
                at,
                None,
                |wire| channels.wrap(wire, &signer, at, &mut OsEntropy),
            )
            .unwrap();
        let carrier = source
            .session
            .pending_carriers(&source.ledger)
            .unwrap()
            .remove(0);
        source
            .session
            .arm_carrier(
                &mut source.ledger,
                carrier.id,
                0,
                carrier.grants[0].id,
                at,
                None,
            )
            .unwrap();
        source.reject(at).unwrap();
        let mut target = Ledger::open(&target_layout, &mut OsEntropy).unwrap();
        let destination = digest(target_layout.database.as_os_str().as_encoded_bytes());
        let setup_id = source.session.intent().unwrap().intent().unwrap().id();
        let record = source
            .session
            .prepare_refusal_transfer(
                &mut source.ledger,
                destination,
                target.history_identity(),
                source.coordination,
                at,
            )
            .unwrap();
        assert_eq!(record.state, 0);
        assert!(source
            .ledger
            .negotiation_handoff(setup_id, 0)
            .unwrap()
            .is_none());
        assert!(!source.session.service_active(at));
        let visible = crate::socket::hub::Authority::adopted();
        assert!(
            !source.session.delivery_allowed(at, Some(&visible)),
            "foreground execution cannot bypass an in-progress ownership transfer"
        );
        drop(source); // Prepared committed, protected fence not yet appended.
        let mut source =
            Participant::reopen(&source_layout, key(77), Some(account(78)), chain(), at + 1)
                .unwrap();
        assert!(!source.session.service_active(at + 1));
        assert_eq!(
            source.ledger.negotiation_transfer().unwrap().unwrap().state,
            1
        );
        let bytes = source
            .session
            .export_refusal(
                &mut source.ledger,
                destination,
                target.history_identity(),
                source.coordination,
                at + 2,
            )
            .unwrap();
        assert_eq!(bytes, record.payload);
        assert!(source
            .session
            .confirm_refusal_import(&mut source.ledger, &target, &bytes)
            .is_err());
        target.connection().execute_batch("CREATE TRIGGER fail_import BEFORE INSERT ON negotiation_transfer_import BEGIN SELECT RAISE(ABORT,'injected target import failure'); END;").unwrap();
        assert!(Session::import_refusal(&mut target, &bytes, destination).is_err());
        assert!(target.ensure_usable().is_err());
        assert_eq!(
            target
                .connection()
                .query_row(
                    "SELECT COUNT(*) FROM negotiation_pending_carriers",
                    [],
                    |row| row.get::<_, usize>(0)
                )
                .unwrap(),
            0
        );
        target
            .connection()
            .execute_batch("DROP TRIGGER fail_import")
            .unwrap();
        drop(target); // Protected decision exists; target SQL transaction did not commit.
        let mut target = Ledger::open(&target_layout, &mut OsEntropy).unwrap();
        let imported = Session::import_refusal(&mut target, &bytes, destination).unwrap();
        let held = imported.pending_carriers(&target).unwrap().remove(0);
        assert_eq!(held.event, carrier.event);
        assert_eq!(held.wire, carrier.wire);
        assert_eq!(
            held.grants[0].state,
            crate::store::orderings::negotiation::GrantState::Armed
        );
        assert_eq!(held.grants[0].id, carrier.grants[0].id);
        let before = target.negotiation_snapshot().unwrap();
        drop(imported); // Target committed, source Complete not yet written.
        Session::import_refusal(&mut target, &bytes, destination).unwrap();
        assert_eq!(before, target.negotiation_snapshot().unwrap());
        source
            .session
            .confirm_refusal_import(&mut source.ledger, &target, &bytes)
            .unwrap();
        assert_eq!(
            source.ledger.negotiation_transfer().unwrap().unwrap().state,
            2
        );
        assert_eq!(
            source
                .session
                .export_refusal(
                    &mut source.ledger,
                    destination,
                    target.history_identity(),
                    source.coordination,
                    at + 9
                )
                .unwrap(),
            bytes
        );
        let mut wrong = Ledger::open(&layout("delivery-transfer-wrong"), &mut OsEntropy).unwrap();
        assert!(Session::import_refusal(&mut wrong, &bytes, destination).is_err());
        assert!(wrong.negotiation_snapshot().unwrap().is_none());
    }
    #[test]
    fn legacy_fence_without_manifest_cannot_invent_a_transfer() {
        let at = 1_800_440_000;
        let source_layout = layout("delivery-transfer-legacy");
        let mut source =
            Participant::found(&source_layout, setup(), key(79), account(80), at).unwrap();
        source.reject(at).unwrap();
        let setup = source.session.intent().unwrap().intent().unwrap().id();
        source
            .ledger
            .fence_negotiation_handoff(setup, 0, [9; 32])
            .unwrap();
        drop(source);
        let mut source =
            Participant::reopen(&source_layout, key(79), Some(account(80)), chain(), at + 1)
                .unwrap();
        assert!(!source.session.service_active(at + 1));
        assert!(source
            .session
            .export_refusal(
                &mut source.ledger,
                [9; 32],
                [8; 32],
                source.coordination,
                at + 1
            )
            .is_err());
        assert!(source.ledger.negotiation_transfer().unwrap().is_none());
    }
}
