//! Negative-state work retains the original store and ordering, never a live
//! signing continuation. The native adapter retains one lane and lease while
//! stepping marker, journal and SQL effects.
use super::*;
use crate::store::orderings::{journal_worker, NonceEvidence, ProtocolRead, SupplyMaintenance};

pub(crate) enum Step<T> {
    Ready(T),
    Maintenance(MaintenanceRequest),
}
impl<T> Step<T> {
    pub(super) fn map<U>(self, f: impl FnOnce(T) -> U) -> Step<U> {
        match self {
            Self::Ready(value) => Step::Ready(f(value)),
            Self::Maintenance(work) => Step::Maintenance(work),
        }
    }
}

enum Action {
    Orphan,
    Retire {
        header: Id,
    },
    Burn {
        header: Id,
        checkpoint: Id,
        mask: u32,
    },
    Clean {
        header: Id,
        confirmed: Id,
    },
}

#[expect(
    clippy::large_enum_variant,
    reason = "Keep the captured supply read by value for one maintenance operation and preserve its original ownership."
)]
enum Selection {
    Supply(ProtocolRead<storage::Window>),
    Orphan(Box<ProtocolRead<crate::store::nonce_windows::Window>>),
}

/// Planning does not append or touch markers; native reads may refresh SQL
/// projections. Reserve capacity before admission. The read pins the original
/// opening and both journal and SQL revisions.
pub(crate) struct MaintenanceRequest {
    read: Selection,
    action: Action,
    authority: crate::socket::hub::Authority,
    live: Weak<AtomicBool>,
    pending: Weak<Mutex<BTreeSet<Id>>>,
    failure: Option<Error>,
}
impl MaintenanceRequest {
    pub(super) fn orphan(
        owner: &Owner,
        ledger: &Ledger,
        id: [u8; 16],
        scope: &crate::motion::nonce_window::Scope,
    ) -> Result<Self, Error> {
        owner.check()?;
        Ok(Self {
            read: Selection::Orphan(Box::new(ledger.tally_orphan_allocation_read(id, scope)?)),
            action: Action::Orphan,
            authority: owner.authority.clone(),
            live: Arc::downgrade(&owner.live),
            pending: Arc::downgrade(&owner.pending),
            failure: None,
        })
    }
    pub(super) fn burn(
        owner: &Owner,
        ledger: &Ledger,
        header: Id,
        checkpoint: Id,
        mask: u32,
    ) -> Result<Self, Error> {
        Self::new(
            owner,
            ledger,
            header,
            Action::Burn {
                header,
                checkpoint,
                mask,
            },
        )
    }
    pub(super) fn retire(owner: &Owner, ledger: &Ledger, header: Id) -> Result<Self, Error> {
        Self::new(owner, ledger, header, Action::Retire { header })
    }
    pub(super) fn clean(
        owner: &Owner,
        ledger: &Ledger,
        header: Id,
        confirmed: Id,
    ) -> Result<Self, Error> {
        Self::new(owner, ledger, header, Action::Clean { header, confirmed })
    }
    fn new(owner: &Owner, ledger: &Ledger, header: Id, action: Action) -> Result<Self, Error> {
        owner.check()?;
        Ok(Self {
            read: Selection::Supply(ledger.tally_supply_window_read(header)?),
            action,
            authority: owner.authority.clone(),
            live: Arc::downgrade(&owner.live),
            pending: Arc::downgrade(&owner.pending),
            failure: None,
        })
    }
    pub(super) fn fail_after(mut self, error: Error) -> Self {
        self.failure = Some(error);
        self
    }

    pub(crate) fn dispatch(
        self,
        ledger: &mut Ledger,
        _marker: &dyn NonceMarker,
        lane: journal_worker::Reservation,
    ) -> Result<MaintenanceFlight, Error> {
        if !self.authority.is_current()
            || !self
                .live
                .upgrade()
                .is_some_and(|v| v.load(Ordering::Acquire))
        {
            return Err(Error::Closed);
        }
        if let Selection::Orphan(read) = &self.read {
            if !matches!(self.action, Action::Orphan) {
                return Err(Error::Binding);
            }
            let window = read.current(ledger)?.clone();
            return Ok(MaintenanceFlight {
                effects: Effects::Maintenance(Box::new(
                    ledger.prepare_orphan_maintenance(&window, lane)?,
                )),
                header: None,
                pending: self.pending,
                failure: self.failure,
            });
        }
        let Selection::Supply(read) = &self.read else {
            return Err(Error::Binding);
        };
        let window = read.current(ledger)?.clone();
        if let Action::Burn {
            header,
            checkpoint,
            mask,
        } = self.action
        {
            let h = window.decoded().map_err(|_| Error::Binding)?.header;
            let slot = ledger.tally_checkpoint_slot((h.policy, h.owner_seal))?;
            let latest = slot
                .latest()
                .map_err(|_| Error::Binding)?
                .ok_or(Error::Binding)?;
            let cp = latest.checkpoint().map_err(|_| Error::Binding)?;
            let entry = cp
                .windows
                .iter()
                .find(|w| w.header == header)
                .ok_or(Error::Binding)?;
            let index = ledger.nonce_windows()?;
            let allocation = index
                .windows
                .get(&window.allocation)
                .ok_or(Error::Binding)?;
            if window.retired
                || allocation.retired.is_some()
                || latest.event() != checkpoint
                || h.id().map_err(|_| Error::Binding)? != header
                || entry.count != h.count
                || allocation.descriptor.scope != storage::scope(&h)
                || mask == 0
                || entry.unavailable & !allocation.used() != mask
            {
                return Err(Error::Binding);
            }
            read.current(ledger)?;
            return Ok(MaintenanceFlight {
                effects: Effects::Evidence(Box::new(
                    ledger
                        .prepare_nonce_burn(window.allocation, storage::scope(&h), mask, lane)
                        .map_err(marker_error)?,
                )),
                header: Some(header),
                pending: self.pending,
                failure: self.failure,
            });
        }
        let (header, cleanup) = match self.action {
            Action::Retire { header } => (header, false),
            Action::Burn { .. } | Action::Orphan => return Err(Error::Binding),
            Action::Clean { header, confirmed } => {
                let h = window.decoded().map_err(|_| Error::Binding)?.header;
                let slot = ledger.tally_checkpoint_slot((h.policy, h.owner_seal))?;
                let proof = slot.confirmed.as_ref().ok_or(Error::Binding)?;
                if !window.retired
                    || proof.event() != confirmed
                    || slot
                        .latest()
                        .map_err(|_| Error::Binding)?
                        .is_none_or(|p| p.event() != confirmed)
                    || proof
                        .checkpoint()
                        .map_err(|_| Error::Binding)?
                        .windows
                        .iter()
                        .any(|w| w.header == header)
                    || ledger.fixed_window_has_active_work(window.allocation)?
                {
                    return Err(Error::Binding);
                }
                (header, true)
            }
        };
        read.current(ledger)?;
        Ok(MaintenanceFlight {
            effects: Effects::Maintenance(Box::new(
                ledger.prepare_supply_maintenance(header, cleanup, lane)?,
            )),
            header: Some(header),
            pending: self.pending,
            failure: self.failure,
        })
    }
    #[cfg(test)]
    pub(super) fn complete(
        self,
        ledger: &mut Ledger,
        marker: &dyn NonceMarker,
    ) -> Result<(), Error> {
        let mut flight = self.dispatch(ledger, marker, journal_worker::Reservation::new()?)?;
        let until = crate::clock::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match flight.poll(ledger, Some(marker)) {
                std::task::Poll::Ready(result) => return result,
                std::task::Poll::Pending => {
                    assert!(
                        crate::clock::Instant::now() < until,
                        "maintenance completion timeout"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
        }
    }
}

enum Effects {
    Maintenance(Box<SupplyMaintenance>),
    Evidence(Box<NonceEvidence>),
}

pub(crate) struct MaintenanceFlight {
    // Keep the existing Member stack footprint bounded as stages are added.
    effects: Effects,
    header: Option<Id>,
    pending: Weak<Mutex<BTreeSet<Id>>>,
    failure: Option<Error>,
}
impl MaintenanceFlight {
    pub(crate) fn ready(&mut self) -> bool {
        match &mut self.effects {
            Effects::Maintenance(job) => job.ready(),
            Effects::Evidence(job) => job.ready(),
        }
    }
    /// One native phase per owner turn. No live authority is reconstructed by
    /// finishing admitted negative-state work, even after the owner closes.
    pub(crate) fn poll(
        &mut self,
        ledger: &mut Ledger,
        marker: Option<&dyn NonceMarker>,
    ) -> std::task::Poll<Result<(), Error>> {
        use std::task::Poll;
        let job = match &mut self.effects {
            Effects::Evidence(job) => {
                return match job.poll(ledger, marker) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Err(error)) => Poll::Ready(Err(marker_error(error))),
                    Poll::Ready(Ok(
                        roundtable_core::runtime::nonce_evidence::Outcome::Burn(_),
                    )) => Poll::Ready(Ok(())),
                    Poll::Ready(Ok(_)) => Poll::Ready(Err(Error::Binding)),
                }
            }
            Effects::Maintenance(job) => job,
        };
        match job.poll(ledger, marker) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => Poll::Ready((|| {
                if !job.retired() {
                    return Err(Error::Binding);
                }
                if let (Some(header), Some(pending)) = (self.header, self.pending.upgrade()) {
                    pending.lock().map_err(|_| Error::Closed)?.remove(&header);
                }
                self.failure.take().map_or(Ok(()), Err)
            })()),
        }
    }
}
