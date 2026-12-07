//! Portable refusal evidence and a bounded, read-only invitation observer.
use super::codec::{a, b, decode, encode};
use super::*;
use crate::socket::{courier::Courier, event::Window, recovery_schedule::RecoverySchedule};
use crate::table::runtime::{Runtime, RuntimeLink};
use crate::TableStream;
use std::time::Duration;

/// Public original refusal with exactly the authority needed to verify it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RefusalEvidence {
    intent: Wire,
    claim: Option<Wire>,
    refusal: Wire,
}

#[cfg(test)]
#[path = "refusal_tests.rs"]
mod tests;
impl RefusalEvidence {
    /// Authenticate a refusal and its optional standalone coordination claim.
    pub fn new(intent: Wire, claim: Option<Wire>, refusal: Wire) -> Result<Self, Error> {
        if !matches!(refusal, Wire::Reject { .. })
            || claim
                .as_ref()
                .is_some_and(|w| !matches!(w, Wire::Claim { .. }))
        {
            return Err(Error::Malformed);
        }
        refusal.verify(&intent, &claim.iter().cloned().collect::<Vec<_>>())?;
        Ok(Self {
            intent,
            claim,
            refusal,
        })
    }
    /// Canonical public archive bytes. This archive is never itself a wire message.
    pub fn encode(&self) -> Vec<u8> {
        encode(&a([
            b(self.intent.encode()),
            b(self.claim.as_ref().map(Wire::encode).unwrap_or_default()),
            b(self.refusal.encode()),
        ]))
    }
    /// Authenticate a retained public archive.
    pub fn decode(raw: &[u8]) -> Result<Self, Error> {
        let value = decode(raw, 10240)?;
        let f = value.array(3)?;
        let claim = f[1].bytes(0, 512)?;
        Self::new(
            Wire::decode(f[0].bytes(1, 8192)?)?,
            if claim.is_empty() {
                None
            } else {
                Some(Wire::decode(claim)?)
            },
            Wire::decode(f[2].bytes(1, 512)?)?,
        )
    }
    /// Exact attempt bound by the original founder signature.
    pub fn setup(&self) -> Id {
        self.intent.intent().expect("verified intent").id()
    }
    /// Refusing seat, in zero-based protocol order.
    pub fn seat(&self) -> u8 {
        match &self.refusal {
            Wire::Reject { authority, .. } => authority.seat,
            _ => unreachable!(),
        }
    }
    /// Stable refusal identity, independent of diagnostic details.
    pub fn id(&self) -> Id {
        self.refusal.subject().expect("refusal subject").id
    }
    pub(crate) fn originals(&self) -> Vec<Wire> {
        self.claim
            .iter()
            .cloned()
            .chain([self.refusal.clone()])
            .collect()
    }
}
/// Read-only progress; absence of a refusal is never proof of compatibility.
#[derive(Clone, Debug)]
pub struct Observation {
    /// Verified original refusal evidence, at most one per seat.
    pub refusals: Vec<RefusalEvidence>,
    /// Both planes completed a bounded current scan on every configured route,
    /// without unresolved pages, gaps or unvalidated refusal dependencies.
    pub scanned: bool,
    /// Every configured endpoint was unavailable in this turn.
    pub unavailable: bool,
}
/// Ephemeral invitation review. It never enrolls, signs, publishes, or records consent.
pub struct InvitationObserver {
    intent: Wire,
    channels: carrier::Channels,
    lanes: [Courier<TableStream, RuntimeLink>; 2],
    recovery: RecoverySchedule,
    runtime: Runtime,
    claims: Vec<Wire>,
    pending: Vec<Wire>,
    refusals: Vec<RefusalEvidence>,
    check_episode: u64,
    check_dependencies: Option<Vec<Wire>>,
}
impl InvitationObserver {
    /// An idempotent finite read goal, independent of acceptance and continuing
    /// recovery. The original requested time is retained across admission waits.
    pub fn begin_check(&mut self, episode: u64, requested_at: u64) {
        if episode == 0 || episode <= self.check_episode {
            return;
        }
        self.check_episode = episode;
        self.check_dependencies = None;
        for lane in &mut self.lanes {
            lane.begin_observation(episode, requested_at);
        }
    }
    /// Only dependencies belonging to the captured observation can hold it
    /// open. Later input is still verified and any refusal remains authoritative.
    pub fn check_complete(&self, episode: u64) -> bool {
        episode != 0
            && self.check_episode == episode
            && self
                .lanes
                .iter()
                .all(|lane| lane.observation_complete(episode))
            && self
                .check_dependencies
                .as_ref()
                .is_some_and(|dependencies| {
                    dependencies
                        .iter()
                        .all(|pending| !self.pending.contains(pending))
                })
    }
    /// Fence received setup/control prefixes before the local acceptance commit.
    pub fn seal_ingress(&mut self) {
        for lane in &mut self.lanes {
            lane.seal_ingress();
        }
    }
    /// Whether all frozen evidence was reduced successfully.
    pub fn ingress_drained(&self) -> bool {
        self.lanes.iter().all(Courier::ingress_drained)
    }

    /// A captured-prefix gap must fail acceptance, even after its queue empties.
    pub fn ingress_failed(&self) -> bool {
        self.lanes.iter().any(Courier::ingress_failed)
    }

    /// Replace the observer's logical relay owner without carrying old requests.
    pub fn set_transport_authority(&mut self, authority: crate::socket::hub::Authority) {
        if self.runtime.set_authority(authority) {
            let now = self.runtime.now_unix();
            for lane in &mut self.lanes {
                lane.detach_transport(now);
            }
        }
    }
    /// Start a private, bounded scan using only invitation read capability.
    pub fn new(invitation: &PrivateInvitation, now: u64) -> Result<Self, Error> {
        let intent = invitation.intent.clone();
        let channels = carrier::Channels::new(&intent, &invitation.formation_secret)?;
        let core = intent.intent()?;
        let routes = core.formation_routes.clone();
        let lane = |control| {
            Courier::new(
                channels.stream(control).addressing(),
                routes.clone(),
                0,
                Window {
                    table_created: core.table_created,
                    backdate_margin: 7200,
                    now,
                },
            )
            .map_err(|_| Error::Malformed)
        };
        let mut lanes = [lane(false)?, lane(true)?];
        let recovery = RecoverySchedule::new_formation(now);
        for (lane, courier) in lanes.iter_mut().enumerate() {
            courier
                .enable_scoped_recovery(
                    if lane == 0 { "setup" } else { "control" },
                    &intent.intent()?.id(),
                    &[],
                    now,
                )
                .map_err(|_| Error::Storage)?;
        }
        Ok(Self {
            intent,
            channels,
            lanes,
            recovery,
            runtime: Runtime::production(),
            claims: vec![],
            pending: vec![],
            refusals: vec![],
            check_episode: 0,
            check_dependencies: None,
        })
    }
    /// Read both authority and control lanes with independent bounded turns.
    pub fn poll(&mut self, now: u64) -> Result<Observation, Error> {
        self.poll_bounded(now, Duration::from_secs(1))
    }
    /// Share one caller budget across both planes rather than giving each
    /// plane a fresh timeout after earlier work consumed it.
    pub fn poll_bounded(&mut self, now: u64, budget: Duration) -> Result<Observation, Error> {
        self.poll_until(
            now,
            crate::elapsed::Deadline::after(budget)
                .unwrap_or_else(|_| crate::elapsed::Deadline::expired()),
        )
    }
    /// Retain the caller's original sleep-aware bound across both lanes.
    pub fn poll_until(
        &mut self,
        now: u64,
        deadline: crate::elapsed::Deadline,
    ) -> Result<Observation, Error> {
        let deadline = crate::socket::seams::Deadline::from_bound(deadline);
        let mut down = 0;
        for (position, lane) in [1, 0].into_iter().enumerate() {
            let remaining = deadline.remaining().unwrap_or_default();
            let lanes_left = 2usize.saturating_sub(position);
            let p = self.runtime.pump_with_recovery_until(
                &mut self.lanes[lane],
                self.channels.stream(lane == 1),
                16,
                deadline.capped(remaining / u32::try_from(lanes_left).unwrap_or(1)),
                &mut self.recovery,
            );
            down += p.relays_down + p.relays_refused;
            let mut handled = std::collections::BTreeSet::new();
            let admitted_count = p.admitted.len();
            for event in p.admitted {
                handled.insert(event.id);
                let Ok(w) = self.channels.open(lane == 1, &event.content) else {
                    continue;
                };
                if matches!(w, Wire::Claim { .. }) && w.verify(&self.intent, &[]).is_ok() {
                    let seat = match &w {
                        Wire::Claim { core, .. } => core.seat,
                        _ => unreachable!(),
                    };
                    if !self.claims.iter().any(|held| held.subject() == w.subject())
                        && self
                            .claims
                            .iter()
                            .filter(|held| matches!(held,Wire::Claim{core,..} if core.seat==seat))
                            .count()
                            < 2
                    {
                        self.claims.push(w);
                    }
                } else if let Wire::Reject { authority, .. } = &w {
                    let claim=self.claims.iter().find(|c|matches!(c,Wire::Claim{core,..} if core.seat==authority.seat && Some(core.id())==authority.claim)).cloned();
                    match RefusalEvidence::new(self.intent.clone(), claim, w.clone()) {
                        Ok(proof) => {
                            if !self.refusals.iter().any(|p| p.id() == proof.id()) {
                                self.refusals.push(proof);
                            }
                        }
                        Err(Error::Dependency)
                            if authority.setup == self.intent.intent()?.id()
                                && authority.seat < self.intent.intent()?.members
                                && !self.pending.contains(&w)
                                && self
                                    .pending
                                    .iter()
                                    .filter(|p| p.seat() == Some(authority.seat))
                                    .count()
                                    < 2 =>
                        {
                            self.pending.push(w)
                        }
                        Err(Error::Dependency)
                            if authority.setup == self.intent.intent()?.id()
                                && authority.seat < self.intent.intent()?.members
                                && !self.pending.contains(&w) =>
                        {
                            handled.remove(&event.id);
                        }
                        _ => {}
                    }
                }
            }
            let checkpoints = p
                .recovery_pages
                .into_iter()
                .map(|page| page.resolve(&handled, now.saturating_add(5)))
                .collect::<Vec<_>>();
            // This invitation observer intentionally owns only bounded ephemeral
            // validated evidence; it has no durable account or consent state.
            for credit in &p.transport_credits {
                if handled.len() < admitted_count {
                    credit.retire_incomplete();
                } else {
                    credit.committed();
                }
            }
            self.lanes[lane].recovery_committed(&checkpoints, &handled);
            if let Some(cursor) = p.proposed_cursor {
                self.lanes[lane].cursor_committed(cursor);
            }
            self.lanes[lane].observation_processed();
        }
        let mut pending = vec![];
        for refusal in self.pending.drain(..) {
            let (seat, claim_id) = match &refusal {
                Wire::Reject { authority, .. } => (authority.seat, authority.claim),
                _ => continue,
            };
            let claim=self.claims.iter().find(|w|matches!(w,Wire::Claim{core,..} if core.seat==seat && Some(core.id())==claim_id)).cloned();
            match RefusalEvidence::new(self.intent.clone(), claim, refusal.clone()) {
                Ok(e) => {
                    if !self.refusals.iter().any(|old| old.id() == e.id()) {
                        self.refusals.push(e);
                    }
                }
                Err(Error::Dependency) => pending.push(refusal),
                _ => {}
            }
        }
        self.pending = pending;
        if self.check_episode != 0
            && self.check_dependencies.is_none()
            && self
                .lanes
                .iter()
                .all(|lane| lane.observation_complete(self.check_episode))
        {
            self.check_dependencies = Some(self.pending.clone());
        }
        let scanned = self.pending.is_empty() && self.lanes.iter().all(Courier::recovery_complete);
        Ok(Observation {
            refusals: self.refusals.clone(),
            scanned,
            unavailable: down >= self.intent.intent()?.formation_routes.len() * 2,
        })
    }
}
