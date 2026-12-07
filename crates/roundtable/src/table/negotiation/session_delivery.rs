//! Durable, exact-byte carrier grants and independently scoped page checkpoints.
use super::*;
use crate::socket::courier::RecoveryCandidate;
use crate::socket::event::{admit, Minted, Window};
use crate::store::orderings::negotiation::{
    GrantObservation, GrantState, PendingCarrier, RecoveryRow, RouteGrant,
};
use bitcoin::hashes::{sha256, Hash};

fn digest(bytes: &[u8]) -> Id {
    sha256::Hash::hash(bytes).to_byte_array()
}
impl Session {
    pub(crate) fn quiet_formation(
        &self,
        ledger: &Ledger,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
    ) -> Result<bool, Error> {
        let Outcome::Formed(exact) = self.outcome()? else {
            return Ok(false);
        };
        if self.state.hold
            || self.state.recovery.is_none()
            || !self.delivery_allowed(now, foreground)
            || self.agreement_receipts()?.0 != self.intent()?.intent()?.members as usize
            || !self.pending_carriers(ledger)?.is_empty()
            || self
                .next_wake_for(now, foreground)
                .is_some_and(|at| at <= self.state.clock.max(now))
        {
            return Ok(false);
        }
        if (self.intent()?.intent()?.choice.frost())
            && !self.state.frost_backup_verified
        {
            return Ok(false);
        }
        let Some(proof) = ledger
            .negotiation_receipt_delivery()
            .map_err(|_| Error::Storage)?
        else {
            return Ok(false);
        };
        self.validate_pending_carriers(
            ledger.history_identity(),
            std::slice::from_ref(&proof.carrier),
        )?;
        let kind = if self.intent()?.intent()?.choice.frost()
        {
            9
        } else {
            7
        };
        Ok(proof.agreement == exact
            && matches!(Wire::decode(&proof.carrier.wire)?, Wire::Receipt { authority, subjects, .. }
            if authority.seat == self.seat() && subjects.contains(&Subject { kind, id: exact })))
    }
    pub(crate) fn pending_carriers(&self, ledger: &Ledger) -> Result<Vec<PendingCarrier>, Error> {
        let pending = ledger.negotiation_pending().map_err(|_| Error::Storage)?;
        self.validate_pending_carriers(ledger.history_identity(), &pending)?;
        Ok(pending)
    }
    pub(super) fn validate_pending_carriers(
        &self,
        owner: Id,
        pending: &[PendingCarrier],
    ) -> Result<(), Error> {
        let intent = self.intent()?;
        let core = intent.intent()?;
        let channels = self.channels()?;
        if pending.len() > 2 || (pending.len() == 2 && pending[0].lane == pending[1].lane) {
            return Err(Error::Storage);
        }
        for carrier in pending {
            if !carrier.bounded() {
                return Err(Error::Storage);
            }
            if carrier.setup != core.id()
                || carrier.owner != owner
                || carrier.seat != self.seat()
                || carrier.revision > self.revision
                || carrier.routes != core.formation_routes
            {
                return Err(Error::Storage);
            }
            let wire = Wire::decode(&carrier.wire)?;
            if wire.encode() != carrier.wire
                || wire.archive_only()
                || u8::from(wire.control_lane()) != carrier.lane
                || carrier.original
                    != wire
                        .subject()
                        .map_or_else(|| digest(&carrier.wire), |subject| subject.id)
            {
                return Err(Error::Storage);
            }
            wire.verify(&intent, &self.state.claims()?)?;
            let event = admit(
                &carrier.event,
                &channels.stream(carrier.lane == 1).addressing(),
                Window {
                    table_created: core.table_created,
                    backdate_margin: 7200,
                    now: carrier.expires,
                },
            )
            .map_err(|_| Error::Storage)?;
            if event.id != carrier.id
                || event.created_at > carrier.expires
                || event.created_at.saturating_add(30) < carrier.expires
                || channels.open(carrier.lane == 1, &event.content)?.encode() != carrier.wire
            {
                return Err(Error::Storage);
            }
            for (route, grant) in carrier.grants.iter().enumerate() {
                let mut key = b"Roundtable/Negotiation/CarrierGrant/v1".to_vec();
                key.extend(carrier.id);
                key.push(route as u8);
                if grant.id != digest(&key) {
                    return Err(Error::Storage);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn urgent_refusal(&self) -> bool {
        self.state.originals.iter().any(|original| {
            original.next <= self.state.clock
                && Wire::decode(&original.raw).is_ok_and(|wire| wire.kind() == 5)
        })
    }
    pub(crate) fn reserve_carrier(
        &mut self,
        ledger: &mut Ledger,
        key: Option<&SecretKey>,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
        mut mint: impl FnMut(&Wire) -> Result<Minted, Error>,
    ) -> Result<bool, Error> {
        let setup = self.intent()?.intent()?.id();
        let owner = ledger.history_identity();
        let seat = self.seat();
        let revision = self.revision + 1;
        let routes = self.intent()?.intent()?.formation_routes.clone();
        let expires = if foreground.is_some_and(crate::socket::hub::Authority::is_current) {
            now.saturating_add(30)
        } else {
            now.saturating_add(30).min(self.service_deadline())
        };
        self.next_publication_inner(
            ledger,
            key,
            now,
            |wire| {
                let event = mint(wire)?;
                let raw = wire.encode();
                let size = event.event.len();
                let grants = routes
                    .iter()
                    .enumerate()
                    .map(|(route, _)| {
                        let mut bytes = b"Roundtable/Negotiation/CarrierGrant/v1".to_vec();
                        bytes.extend(event.id);
                        bytes.push(route as u8);
                        RouteGrant {
                            id: digest(&bytes),
                            state: GrantState::Reserved,
                            observed: None,
                        }
                    })
                    .collect();
                Ok((
                    size,
                    Some(PendingCarrier {
                        setup,
                        owner,
                        seat,
                        revision,
                        lane: u8::from(wire.control_lane()),
                        id: event.id,
                        original: wire
                            .subject()
                            .map_or_else(|| digest(&raw), |subject| subject.id),
                        wire: raw,
                        event: event.event,
                        expires,
                        routes: routes.clone(),
                        grants,
                    }),
                ))
            },
            true,
            foreground,
        )
        .map(|wire| wire.is_some())
    }
    /// Close a turn. One that changed nothing writes nothing: a formed seat is
    /// polled for days, several times a second, and nearly every turn finds no
    /// message and nothing due.
    ///
    /// Time alone is written only when it carries the clock past the lease.
    /// That is the one expiry this state holds, and a clock set back after a
    /// restart must not revive it once observed. Until then the saved clock
    /// may trail the one in memory; every transition still writes the time it
    /// was made at.
    pub(super) fn commit_turn(
        &mut self,
        ledger: &mut Ledger,
        mut next: Snapshot,
        recovery: &[RecoveryRow],
    ) -> Result<(), Error> {
        next.try_seal()?;
        let lease = self.state.lease();
        let mut seen = self.state.clone();
        seen.tick(next.clock);
        if recovery.is_empty() && seen == next && !(self.state.clock < lease && lease <= next.clock)
        {
            self.state = next;
            return Ok(());
        }
        self.commit_delivery(ledger, next, None, recovery)
    }
    pub(super) fn commit_delivery(
        &mut self,
        ledger: &mut Ledger,
        mut next: Snapshot,
        pending: Option<&[PendingCarrier]>,
        recovery: &[RecoveryRow],
    ) -> Result<(), Error> {
        next.try_seal()?;
        let setup = next.intent()?.intent()?.id();
        let stored = next.stored()?;
        ledger
            .commit_negotiation_with_delivery(
                setup,
                next.seat,
                self.revision,
                &stored,
                None,
                crate::store::orderings::negotiation::DeliveryCommit {
                    pending,
                    recovery,
                    imported: None,
                },
            )
            .map_err(|_| Error::Storage)?;
        self.state = next;
        self.revision += 1;
        Ok(())
    }
    pub(crate) fn arm_carrier(
        &mut self,
        ledger: &mut Ledger,
        carrier: Id,
        route: usize,
        grant: Id,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
    ) -> Result<bool, Error> {
        let mut pending = self.pending_carriers(ledger)?;
        let Some(held) = pending.iter_mut().find(|held| held.id == carrier) else {
            return Ok(false);
        };
        if !self.delivery_allowed(now, foreground) || self.state.clock.max(now) >= held.expires {
            return Ok(false);
        }
        let attempt = held.grants.get_mut(route).ok_or(Error::Bounds)?;
        if attempt.id != grant {
            return Err(Error::Storage);
        }
        if attempt.state != GrantState::Reserved {
            return Ok(false);
        }
        attempt.state = GrantState::Armed;
        let mut next = self.state.clone();
        next.tick(now);
        self.commit_delivery(ledger, next, Some(&pending), &[])?;
        Ok(true)
    }
    pub(crate) fn observe_carrier(
        &mut self,
        ledger: &mut Ledger,
        carrier: Id,
        route: usize,
        grant: Id,
        observed: GrantObservation,
    ) -> Result<(), Error> {
        let mut pending = self.pending_carriers(ledger)?;
        let Some(held) = pending.iter_mut().find(|held| held.id == carrier) else {
            return Ok(());
        };
        let attempt = held.grants.get_mut(route).ok_or(Error::Bounds)?;
        if attempt.id != grant {
            return Err(Error::Storage);
        }
        if attempt.state == GrantState::Reserved {
            return Err(Error::Storage);
        }
        if attempt.observed == Some(GrantObservation::Accepted)
            || attempt.observed == Some(observed)
        {
            return Ok(());
        }
        attempt.state = GrantState::Observed;
        attempt.observed = Some(observed);
        self.commit_delivery(ledger, self.state.clone(), Some(&pending), &[])
    }
    pub(crate) fn retire_carriers(
        &mut self,
        ledger: &mut Ledger,
        now: u64,
        supersede: Option<Id>,
    ) -> Result<(), Error> {
        let pending = self.pending_carriers(ledger)?;
        let mut next = self.state.clone();
        next.tick(now);
        let mut keep = Vec::new();
        for carrier in &pending {
            let done = carrier
                .grants
                .iter()
                .all(|grant| grant.state == GrantState::Observed);
            if carrier.expires > next.clock && Some(carrier.id) != supersede && !done {
                keep.push(carrier.clone());
                continue;
            }
            // Unattempted expiry is a local scheduling fact. Keep the quota charge,
            // but promptly permit a new carrier instead of fabricating backoff.
            if carrier.grants.iter().all(|grant| {
                grant.state == GrantState::Reserved
                    || grant.observed == Some(GrantObservation::NotStarted)
            }) {
                if let Some(original) = next
                    .originals
                    .iter_mut()
                    .find(|original| original.raw == carrier.wire)
                {
                    original.next = next.clock;
                    // Quota remains charged, but known zero transport attempts
                    // must not ratchet the network backoff exponent.
                    original.attempts = original.attempts.saturating_sub(1);
                }
                if Wire::decode(&carrier.wire)?.kind() == 6 {
                    next.receipt_next = next.clock;
                }
            }
        }
        if keep.len() != pending.len() {
            self.commit_delivery(ledger, next, Some(&keep), &[])?;
        }
        Ok(())
    }
    pub(crate) fn recovery_rows(&self, ledger: &Ledger) -> Result<Vec<RecoveryRow>, Error> {
        let setup = self.intent()?.intent()?.id();
        let routes = self.intent()?.intent()?.formation_routes.clone();
        Ok(ledger
            .negotiation_recovery()
            .map_err(|_| Error::Storage)?
            .into_iter()
            .filter(|row| {
                row.setup == setup
                    && routes.get(row.route as usize) == Some(&row.checkpoint.relay)
                    && row.checkpoint.plane == if row.lane == 0 { "setup" } else { "control" }
            })
            .collect())
    }
    pub(crate) fn receive_page(
        &mut self,
        ledger: &mut Ledger,
        lane: u8,
        arrivals: Vec<(Id, Option<Wire>)>,
        pages: &[RecoveryCandidate],
        now: u64,
    ) -> Result<
        (
            usize,
            Vec<crate::socket::recovery_state::RecoveryCheckpoint>,
            BTreeSet<Id>,
        ),
        Error,
    > {
        let mut next = self.state.clone();
        next.tick(now);
        let mut handled = BTreeSet::new();
        let mut accepted = 0;
        for (id, wire) in arrivals {
            let Some(wire) = wire else {
                handled.insert(id);
                continue;
            };
            // Setup ended at this seat. Take delivery of the page so the relay
            // cursor advances. Only acknowledgements and offers the certificate
            // names go on to intake, which never fails for a sealed seat.
            if next.sealed.is_some() && !matches!(wire.kind(), 2 | 6) {
                handled.insert(id);
                continue;
            }
            let mut candidate = next.clone();
            let result = if wire.archive_only() {
                Err(Error::Malformed)
            } else {
                candidate.intake(&wire)
            };
            match result {
                Ok(changed) => {
                    candidate.drain_pending()?;
                    if serde_json::to_vec(&candidate)
                        .map_err(|_| Error::Storage)?
                        .len()
                        > 8 * 1024 * 1024
                    {
                        continue;
                    }
                    next = candidate;
                    handled.insert(id);
                    accepted += usize::from(changed);
                }
                Err(Error::Dependency) => {
                    if candidate.queue(&wire).is_ok()
                        && serde_json::to_vec(&candidate)
                            .map_err(|_| Error::Storage)?
                            .len()
                            <= 8 * 1024 * 1024
                    {
                        next = candidate;
                        handled.insert(id);
                    }
                }
                Err(Error::Malformed | Error::Unauthorized) => {
                    handled.insert(id);
                }
                Err(Error::Bounds) => (),
                Err(error) => return Err(error),
            }
        }
        let setup = self.intent()?.intent()?.id();
        let routes = self.intent()?.intent()?.formation_routes.clone();
        let mut checkpoints = Vec::new();
        let mut rows = Vec::new();
        for page in pages {
            let checkpoint = page.resolve(&handled, now.saturating_add(5));
            let route = routes
                .iter()
                .position(|route| *route == checkpoint.relay)
                .ok_or(Error::Storage)?;
            if checkpoint.plane != if lane == 0 { "setup" } else { "control" } {
                return Err(Error::Storage);
            }
            if page.changed(&checkpoint) {
                rows.push(RecoveryRow {
                    lane,
                    route: route as u8,
                    setup,
                    checkpoint: checkpoint.clone(),
                });
            }
            checkpoints.push(checkpoint);
        }
        self.commit_turn(ledger, next, &rows)?;
        Ok((accepted, checkpoints, handled))
    }
}
