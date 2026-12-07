//! Bounded local transport work. These records never grant signing authority.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

type Id = [u8; 32];
pub(crate) const MAX_OPEN: usize = 32;
pub(crate) const FRAME: usize = 1024;
pub(crate) const STEPS: u8 = 64;
pub(crate) const BUDGET: usize = FRAME * STEPS as usize;
pub(crate) const LIFETIME: u64 = 900;
// Legacy records without an explicit deadline retain this exact old budget.
pub(crate) const READ_TIME: u64 = 60;
pub(crate) const BROADCAST_TIME: u64 = 120;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Action {
    Approval,
    Decline,
    Resume,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Stop {
    Complete,
    Expired,
    Closed,
    Unavailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Phase {
    Sending,
    Reading {
        outbound: Id,
        observation: u64,
        routes: u8,
        until: u64,
    },
    Checked {
        outbound: Id,
        observation: u64,
        routes: u8,
        processed: u8,
    },
    Broadcasting {
        until: u64,
    },
    Stopped(Stop),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Episode {
    pub generation: u64,
    pub incarnation: u64,
    pub action: Action,
    pub started: u64,
    pub expires: u64,
    pub last_at: u64,
    pub phase: Phase,
    pub remaining: usize,
    pub steps: u8,
}
impl Episode {
    /// A read's own time limit ends that read, never the delivery window.
    pub fn deadline(&self) -> u64 {
        match self.phase {
            Phase::Broadcasting { until } => until,
            _ => self.expires,
        }
    }
    pub fn running(&self) -> bool {
        !matches!(self.phase, Phase::Stopped(_))
    }
    /// A clock that reads earlier than the last record pauses the window:
    /// it is not live, but it has not expired and gains no time.
    pub fn live(&self, now: u64) -> bool {
        self.running() && now >= self.last_at && now < self.deadline()
    }
    /// Only a passed deadline ends a window.
    pub fn expired(&self, now: u64) -> bool {
        self.running() && now >= self.deadline()
    }
    /// A read still inside its own time limit. A timed-out read waits for new
    /// local messages; the same outgoing set never starts a second read.
    pub fn reading(&self, now: u64) -> bool {
        self.live(now) && matches!(self.phase, Phase::Reading { until, .. } if now < until)
    }
    fn awaiting_signature(&self) -> bool {
        self.running()
            && self.action != Action::Decline
            && !matches!(self.phase, Phase::Broadcasting { .. })
    }
    pub fn may_renew(&self) -> bool {
        !matches!(
            self.phase,
            Phase::Stopped(Stop::Complete | Stop::Closed | Stop::Unavailable)
        ) && (self.action != Action::Decline || !matches!(self.phase, Phase::Checked { .. }))
    }
    pub fn needs_work(&self, now: u64) -> bool {
        self.live(now)
            && match self.phase {
                Phase::Checked { .. } => false,
                Phase::Reading { .. } => self.reading(now),
                _ => true,
            }
    }
    fn valid(&self) -> bool {
        self.generation > 0
            && self.started > 0
            && self.incarnation > 0
            && self.started.checked_add(LIFETIME) == Some(self.expires)
            && self.last_at >= self.started
            && self.last_at <= self.expires
            && self.steps <= STEPS
            && self.remaining <= BUDGET
            && (if self.running() {
                self.remaining >= FRAME
            } else {
                self.remaining == 0
            })
            && match self.phase {
                Phase::Reading {
                    outbound,
                    observation,
                    routes,
                    until,
                } => {
                    outbound != [0; 32]
                        && observation > 0
                        && valid_routes(routes)
                        && until <= self.expires
                        && until > self.last_at
                }
                Phase::Checked {
                    outbound,
                    observation,
                    routes,
                    processed,
                } => {
                    outbound != [0; 32]
                        && observation > 0
                        && valid_routes(routes)
                        && processed & !routes == 0
                        && processed.count_ones() > routes.count_ones() / 2
                }
                Phase::Broadcasting { until } => {
                    until <= self.expires
                        && until > self.last_at
                        && until <= self.last_at.saturating_add(BROADCAST_TIME)
                }
                _ => true,
            }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Activation {
    pub generation: u64,
    pub through: u64,
    pub started: u64,
    pub expires: u64,
    pub closed: bool,
}
impl Activation {
    pub fn live(&self, now: u64) -> bool {
        !self.closed && now >= self.started && now < self.expires
    }
    fn credit(&self) -> usize {
        if self.closed {
            0
        } else {
            FRAME
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum Record {
    Activated {
        generation: u64,
        at: u64,
    },
    ActivationClosed {
        generation: u64,
    },
    Renewed {
        txid: Id,
        generation: u64,
        activation: u64,
        at: u64,
    },
    Opened {
        txid: Id,
        generation: u64,
        incarnation: u64,
        action: Action,
        at: u64,
    },
    Read {
        txid: Id,
        generation: u64,
        at: u64,
        outbound: Id,
        observation: u64,
        routes: u8,
        /// The original deadline selected when this read began.
        until: u64,
    },
    Sending {
        txid: Id,
        generation: u64,
        at: u64,
        outbound: Id,
    },
    Checked {
        txid: Id,
        generation: u64,
        at: u64,
        outbound: Id,
        observation: u64,
        processed: u8,
    },
    Broadcast {
        txid: Id,
        generation: u64,
        at: u64,
    },
    Stopped {
        txid: Id,
        generation: u64,
        at: u64,
        reason: Stop,
    },
}
impl Record {
    pub fn txid(&self) -> Id {
        match self {
            Self::Activated { .. } | Self::ActivationClosed { .. } => [0; 32],
            Self::Renewed { txid, .. }
            | Self::Opened { txid, .. }
            | Self::Read { txid, .. }
            | Self::Checked { txid, .. }
            | Self::Sending { txid, .. }
            | Self::Broadcast { txid, .. }
            | Self::Stopped { txid, .. } => *txid,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Index {
    pub generation: u64,
    pub observation: u64,
    pub activation: Option<Activation>,
    pub renewable: BTreeSet<Id>,
    #[serde(with = "crate::store::checkpoint_codec::map")]
    pub episodes: BTreeMap<Id, Episode>,
    pub open: BTreeSet<Id>,
    /// Only incomplete signing work consumes the 32-payment admission cap.
    /// Public decline delivery retains its charged journal budget separately.
    pub awaiting: BTreeSet<Id>,
    pub reserved: usize,
}
fn valid_routes(routes: u8) -> bool {
    routes != 0 && u16::from(routes) & (u16::from(routes) + 1) == 0
}
impl Index {
    pub fn valid(&self) -> bool {
        self.awaiting.len() <= MAX_OPEN
            && self
                .renewable
                .iter()
                .all(|id| self.episodes.get(id).is_some_and(Episode::may_renew))
            && self.activation.as_ref().is_none_or(|a| {
                a.generation > 0
                    && a.generation <= self.generation
                    && a.through < a.generation
                    && a.started > 0
                    && a.started.checked_add(LIFETIME) == Some(a.expires)
            })
            && self.awaiting
                == self
                    .episodes
                    .iter()
                    .filter(|(_, e)| e.awaiting_signature())
                    .map(|(id, _)| *id)
                    .collect()
            && self.open
                == self
                    .episodes
                    .iter()
                    .filter(|(_, e)| e.running())
                    .map(|(id, _)| *id)
                    .collect()
            && self.episodes.iter().all(|(id, e)| {
                *id != [0; 32]
                    && e.valid()
                    && e.generation <= self.generation
                    && match e.phase {
                        Phase::Reading { observation, .. } | Phase::Checked { observation, .. } => {
                            observation <= self.observation
                        }
                        _ => true,
                    }
            })
            && self.episodes.values().try_fold(
                self.activation.as_ref().map_or(0, Activation::credit),
                |sum, e| sum.checked_add(e.remaining),
            ) == Some(self.reserved)
    }
    /// A capacity preview keeps bounded open work plus touched historical rows.
    pub fn preview(&self, touched: impl IntoIterator<Item = Id>) -> Self {
        let mut ids = self.open.clone();
        ids.extend(touched);
        Self {
            generation: self.generation,
            observation: self.observation,
            activation: self.activation.clone(),
            renewable: self.renewable.clone(),
            episodes: ids
                .into_iter()
                .filter_map(|id| self.episodes.get(&id).map(|e| (id, e.clone())))
                .collect(),
            open: self.open.clone(),
            awaiting: self.awaiting.clone(),
            reserved: self.reserved,
        }
    }
    /// Lifecycle closure refunds transport credit without touching consent or
    /// signatures. A newly authored decline retains its own delivery duty.
    /// S17: a settled payment has nothing left to deliver. Its episode goes
    /// and its reservation returns; the generation allocators never rewind.
    pub fn settle(&mut self, txid: Id) -> Option<()> {
        self.renewable.remove(&txid);
        let Some(episode) = self.episodes.remove(&txid) else {
            return Some(());
        };
        self.reserved = self.reserved.checked_sub(episode.remaining)?;
        self.open.remove(&txid);
        self.awaiting.remove(&txid);
        Some(())
    }
    pub fn close_payment(&mut self, txid: Id, keep_decline: bool) -> Option<()> {
        let Some(e) = self.episodes.get_mut(&txid) else {
            return Some(());
        };
        if keep_decline && e.action == Action::Decline {
            return Some(());
        }
        self.reserved = self.reserved.checked_sub(e.remaining)?;
        e.remaining = 0;
        e.phase = Phase::Stopped(Stop::Closed);
        self.open.remove(&txid);
        self.awaiting.remove(&txid);
        self.renewable.remove(&txid);
        Some(())
    }
    /// Newly retained local public work invalidates the previous read fence.
    /// This is folded with the existing publication record, not a new lease.
    pub fn publication_changed(&mut self, txid: Id) {
        if let Some(e) = self.episodes.get_mut(&txid) {
            if e.action != Action::Decline
                && matches!(e.phase, Phase::Reading { .. } | Phase::Checked { .. })
            {
                e.phase = Phase::Sending;
            }
        }
    }
    pub fn observed_payment(&mut self, txid: Id) -> Option<()> {
        let Some(e) = self.episodes.get_mut(&txid) else {
            return Some(());
        };
        self.reserved = self.reserved.checked_sub(e.remaining)?;
        e.remaining = 0;
        e.phase = Phase::Stopped(Stop::Complete);
        self.open.remove(&txid);
        self.awaiting.remove(&txid);
        self.renewable.remove(&txid);
        Some(())
    }
    /// Validate one copied episode before changing the index or reservation.
    pub fn absorb(&mut self, record: &Record, bytes: usize) -> Option<()> {
        if bytes == 0 || bytes > FRAME {
            return None;
        }
        if let Record::Activated { generation, at } = *record {
            // An explicit activation is measured from the current clock, even
            // one that stepped back; generations, not times, order the records.
            if at == 0 || generation != self.generation.checked_add(1)? {
                return None;
            }
            let expires = at.checked_add(LIFETIME)?;
            self.reserved = self
                .reserved
                .checked_sub(self.activation.as_ref().map_or(0, Activation::credit))?
                .checked_add(FRAME)?;
            self.activation = Some(Activation {
                generation,
                through: self.generation,
                started: at,
                expires,
                closed: false,
            });
            self.generation = generation;
            return Some(());
        }
        if let Record::ActivationClosed { generation } = *record {
            let a = self.activation.as_mut()?;
            if a.generation != generation || a.closed {
                return None;
            }
            self.reserved = self.reserved.checked_sub(FRAME)?;
            a.closed = true;
            return Some(());
        }
        if record.txid() == [0; 32] {
            return None;
        }
        let txid = record.txid();
        let mut generation = self.generation;
        let mut observation = self.observation;
        let prior = self.episodes.get(&txid);
        let mut e;
        if let Record::Renewed {
            generation: next,
            activation,
            at,
            ..
        } = *record
        {
            let a = self.activation.as_ref()?;
            let prior = prior?;
            if !a.live(at)
                || a.generation != activation
                || prior.generation > a.through
                || !self.renewable.contains(&txid)
                || next != generation.checked_add(1)?
            {
                return None;
            }
            if prior.action != Action::Decline
                && !self.awaiting.contains(&txid)
                && self.awaiting.len() >= MAX_OPEN
            {
                return None;
            }
            generation = next;
            e = Episode {
                generation,
                incarnation: prior.incarnation,
                action: if prior.action == Action::Decline {
                    Action::Decline
                } else {
                    Action::Resume
                },
                started: a.started,
                expires: a.expires,
                last_at: at,
                phase: Phase::Sending,
                remaining: BUDGET,
                steps: 0,
            };
        } else if let Record::Opened {
            generation: next,
            incarnation,
            action,
            at,
            ..
        } = *record
        {
            if next != generation.checked_add(1)? || at == 0 || incarnation == 0 {
                return None;
            }
            // A new local action opens a fresh window on the current clock.
            if prior.is_some_and(|e| incarnation < e.incarnation) {
                return None;
            }
            if action != Action::Decline
                && !self.awaiting.contains(&txid)
                && self.awaiting.len() >= MAX_OPEN
            {
                return None;
            }
            generation = next;
            e = Episode {
                generation,
                incarnation,
                action,
                started: at,
                expires: at.checked_add(LIFETIME)?,
                last_at: at,
                phase: Phase::Sending,
                remaining: BUDGET,
                steps: 0,
            };
        } else {
            e = prior?.clone();
            let (expected, at) = match *record {
                Record::Read { generation, at, .. }
                | Record::Checked { generation, at, .. }
                | Record::Sending { generation, at, .. }
                | Record::Broadcast { generation, at, .. }
                | Record::Stopped { generation, at, .. } => (generation, at),
                _ => unreachable!(),
            };
            if expected != e.generation || !e.running() {
                return None;
            }
            if let Record::Stopped { reason, .. } = *record {
                if reason == Stop::Expired && e.live(at) {
                    return None;
                }
                e.remaining = 0;
                e.last_at = e.last_at.max(at.min(e.expires));
                e.phase = Phase::Stopped(reason);
            } else {
                let timely = if matches!(record, Record::Broadcast { .. }) {
                    at >= e.last_at && at < e.expires
                } else {
                    e.live(at)
                };
                if !timely || e.steps >= STEPS - 1 || e.remaining < bytes.checked_add(FRAME)? {
                    return None;
                }
                match *record {
                    Record::Read {
                        outbound,
                        observation: next,
                        routes,
                        until,
                        ..
                    } => {
                        if outbound == [0; 32]
                            || until <= at
                            || until > e.expires
                            || !valid_routes(routes)
                            || next != observation.checked_add(1)?
                            || matches!(e.phase, Phase::Broadcasting { .. })
                            || matches!(e.phase,Phase::Reading {outbound: old,..} | Phase::Checked {outbound: old,..} if old == outbound)
                        {
                            return None;
                        }
                        observation = next;
                        e.phase = Phase::Reading {
                            outbound,
                            observation,
                            routes,
                            until,
                        };
                    }
                    Record::Sending { outbound, .. } => {
                        let old = match e.phase {
                            Phase::Reading { outbound, .. } | Phase::Checked { outbound, .. } => {
                                outbound
                            }
                            _ => return None,
                        };
                        if outbound == [0; 32] || outbound == old {
                            return None;
                        }
                        e.phase = Phase::Sending;
                    }
                    Record::Checked {
                        outbound,
                        observation,
                        processed,
                        ..
                    } => {
                        let Phase::Reading {
                            outbound: old,
                            observation: read,
                            routes,
                            ..
                        } = e.phase
                        else {
                            return None;
                        };
                        if !e.reading(at)
                            || outbound != old
                            || observation != read
                            || processed & !routes != 0
                            || processed.count_ones() < routes.count_ones() / 2 + 1
                        {
                            return None;
                        }
                        e.phase = Phase::Checked {
                            outbound,
                            observation,
                            routes,
                            processed,
                        };
                    }
                    Record::Broadcast { .. } => {
                        if e.action == Action::Decline
                            || matches!(e.phase, Phase::Broadcasting { .. })
                        {
                            return None;
                        }
                        e.phase = Phase::Broadcasting {
                            until: at.saturating_add(BROADCAST_TIME).min(e.expires),
                        };
                    }
                    _ => unreachable!(),
                }
                e.last_at = at;
                e.steps += 1;
                e.remaining -= bytes;
                if matches!(e.phase, Phase::Broadcasting { .. }) {
                    // Private completion is proven. Retain only bounded public
                    // handoff control credit, not a whole signing/read budget.
                    e.remaining = e.remaining.min(2 * FRAME);
                }
            }
        }
        if !e.valid() {
            return None;
        }
        let reserved = self
            .reserved
            .checked_sub(prior.map_or(0, |p| p.remaining))?
            .checked_add(e.remaining)?;
        if e.running() {
            self.open.insert(txid);
        } else {
            self.open.remove(&txid);
        }
        if e.awaiting_signature() {
            self.awaiting.insert(txid);
        } else {
            self.awaiting.remove(&txid);
        }
        if !e.may_renew() {
            self.renewable.remove(&txid);
        }
        self.episodes.insert(txid, e);
        self.generation = generation;
        self.observation = observation;
        self.reserved = reserved;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::proposal_journal::{JournalIndex, Record as Journal};
    fn open(id: u8, generation: u64, at: u64) -> Record {
        Record::Opened {
            txid: [id; 32],
            generation,
            incarnation: 1,
            action: Action::Approval,
            at,
        }
    }
    fn apply(i: &mut Index, r: Record) {
        i.absorb(&r, 256).unwrap();
        assert!(i.valid());
    }
    #[test]
    fn decline_delivery_cannot_exhaust_or_borrow_signing_slots() {
        let mut i = Index::default();
        for id in 1..=32 {
            apply(&mut i, open(id, u64::from(id), 100));
        }
        for id in 33..=66 {
            apply(
                &mut i,
                Record::Opened {
                    txid: [id; 32],
                    generation: u64::from(id),
                    incarnation: 1,
                    action: Action::Decline,
                    at: 100,
                },
            );
        }
        assert_eq!(i.awaiting.len(), MAX_OPEN);
        assert_eq!(i.open.len(), 66);
        assert_eq!(
            i.reserved,
            66 * BUDGET,
            "public delivery still pays its entire bounded reservation"
        );
        let before = i.clone();
        assert!(
            i.absorb(&open(67, 67, 100), 256).is_none(),
            "declines cannot lend a signing slot"
        );
        assert_eq!(i, before);
        apply(
            &mut i,
            Record::Read {
                until: 161,
                txid: [33; 32],
                generation: 33,
                at: 101,
                outbound: [4; 32],
                observation: 1,
                routes: 7,
            },
        );
        apply(
            &mut i,
            Record::Checked {
                txid: [33; 32],
                generation: 33,
                at: 102,
                outbound: [4; 32],
                observation: 1,
                processed: 3,
            },
        );
        assert!(!i.episodes[&[33; 32]].needs_work(102));
        assert_eq!(i.awaiting.len(), MAX_OPEN);
    }

    #[test]
    fn signing_delivery_rejects_stale_or_unproved_progress_without_spending_credit() {
        let mut i = Index::default();
        apply(&mut i, open(1, 1, 100));
        apply(
            &mut i,
            Record::Read {
                until: 161,
                txid: [1; 32],
                generation: 1,
                at: 101,
                outbound: [2; 32],
                observation: 1,
                routes: 7,
            },
        );
        let saved = i.clone();
        for r in [
            Record::Checked {
                txid: [1; 32],
                generation: 2,
                at: 102,
                outbound: [2; 32],
                observation: 1,
                processed: 3,
            },
            Record::Checked {
                txid: [1; 32],
                generation: 1,
                at: 102,
                outbound: [3; 32],
                observation: 1,
                processed: 3,
            },
            Record::Checked {
                txid: [1; 32],
                generation: 1,
                at: 102,
                outbound: [2; 32],
                observation: 2,
                processed: 3,
            },
            Record::Checked {
                txid: [1; 32],
                generation: 1,
                at: 102,
                outbound: [2; 32],
                observation: 1,
                processed: 1,
            },
            Record::Checked {
                txid: [1; 32],
                generation: 1,
                at: 102,
                outbound: [2; 32],
                observation: 1,
                processed: 11,
            },
            Record::Read {
                until: 162,
                txid: [1; 32],
                generation: 1,
                at: 102,
                outbound: [2; 32],
                observation: 2,
                routes: 7,
            },
        ] {
            assert_eq!(i.absorb(&r, 256), None);
            assert_eq!(i, saved);
        }
        apply(
            &mut i,
            Record::Checked {
                txid: [1; 32],
                generation: 1,
                at: 103,
                outbound: [2; 32],
                observation: 1,
                processed: 3,
            },
        );
        assert!(!i.episodes[&[1; 32]].needs_work(104));
        apply(
            &mut i,
            Record::Sending {
                txid: [1; 32],
                generation: 1,
                at: 104,
                outbound: [3; 32],
            },
        );
        assert!(i.episodes[&[1; 32]].needs_work(104));
        assert_eq!(i.episodes[&[1; 32]].expires, 1000);
        apply(
            &mut i,
            Record::Read {
                until: 164,
                txid: [1; 32],
                generation: 1,
                at: 104,
                outbound: [3; 32],
                observation: 2,
                routes: 7,
            },
        );
        assert_eq!(i.episodes[&[1; 32]].expires, 1000);
    }
    #[test]
    fn signing_delivery_expiry_and_clock_rollback_never_release_private_authority() {
        let mut j = JournalIndex::empty();
        j.absorb(Journal::SigningDelivery(open(1, 1, 100))).unwrap();
        assert!(j.authorizations.is_empty());
        assert!(j
            .absorb(Journal::SigningDelivery(Record::Broadcast {
                txid: [1; 32],
                generation: 1,
                at: 101
            }))
            .is_none());
        assert!(j
            .absorb(Journal::SigningDelivery(Record::Stopped {
                txid: [1; 32],
                generation: 1,
                at: 101,
                reason: Stop::Complete
            }))
            .is_none());
        j.absorb(Journal::SigningDelivery(Record::Stopped {
            txid: [1; 32],
            generation: 1,
            at: 99,
            reason: Stop::Expired,
        }))
        .unwrap();
        assert_eq!(j.signing_delivery.reserved, 0);
        assert!(!j.signing_delivery.episodes[&[1; 32]].live(100));
        assert!(j.authorizations.is_empty());
        let bytes = crate::store::journal_state::encode(&j).unwrap();
        let restored = crate::store::journal_state::decode(&bytes).unwrap();
        assert_eq!(restored.signing_delivery, j.signing_delivery);
    }
    #[test]
    fn signing_delivery_capacity_is_open_work_not_payment_lifetime() {
        let mut i = Index::default();
        for n in 1..=32u8 {
            apply(&mut i, open(n, u64::from(n), 100));
        }
        let saved = i.clone();
        assert!(i.absorb(&open(33, 33, 100), 256).is_none());
        assert_eq!(i, saved);
        for n in 1..=32u8 {
            apply(
                &mut i,
                Record::Stopped {
                    txid: [n; 32],
                    generation: u64::from(n),
                    at: 1000,
                    reason: Stop::Expired,
                },
            );
        }
        for n in 33..=99u8 {
            apply(&mut i, open(n, u64::from(n), 1000));
            apply(
                &mut i,
                Record::Stopped {
                    txid: [n; 32],
                    generation: u64::from(n),
                    at: 1900,
                    reason: Stop::Expired,
                },
            );
        }
        assert_eq!(i.reserved, 0);
        assert!(i.open.is_empty());
        let preview = i.preview([[1; 32]]);
        assert_eq!(preview.episodes.len(), 1);
        assert!(preview.valid());
    }
    #[test]
    fn signing_delivery_preserves_its_stop_reserve_under_repeated_new_outputs() {
        let mut i = Index::default();
        apply(&mut i, open(1, 1, 100));
        for n in 1..STEPS {
            apply(
                &mut i,
                Record::Read {
                    until: 100 + u64::from(n) + READ_TIME,
                    txid: [1; 32],
                    generation: 1,
                    at: 100 + u64::from(n),
                    outbound: [n; 32],
                    observation: u64::from(n),
                    routes: 1,
                },
            );
        }
        let saved = i.clone();
        assert!(i
            .absorb(
                &Record::Read {
                    until: 224,
                    txid: [1; 32],
                    generation: 1,
                    at: 164,
                    outbound: [64; 32],
                    observation: 64,
                    routes: 1
                },
                256
            )
            .is_none());
        assert_eq!(i, saved);
        apply(
            &mut i,
            Record::Stopped {
                txid: [1; 32],
                generation: 1,
                at: 164,
                reason: Stop::Unavailable,
            },
        );
        assert_eq!(i.reserved, 0);
    }
    #[test]
    fn signing_delivery_checked_requires_original_read_deadline() {
        let mut index = Index::default();
        apply(&mut index, open(1, 1, 100));
        apply(
            &mut index,
            Record::Read {
                until: 161,
                txid: [1; 32],
                generation: 1,
                at: 101,
                outbound: [2; 32],
                observation: 1,
                routes: 7,
            },
        );
        // The delivery remains live until 1000, but its finite read ends at
        // 161. A majority arriving later cannot certify that expired read.
        for at in [160, 161, 170] {
            let mut candidate = index.clone();
            let accepted = candidate
                .absorb(
                    &Record::Checked {
                        txid: [1; 32],
                        generation: 1,
                        at,
                        outbound: [2; 32],
                        observation: 1,
                        processed: 3,
                    },
                    256,
                )
                .is_some();
            assert_eq!(
                accepted,
                at < 161,
                "Checked at {at} ignored the read deadline"
            );
            if !accepted {
                assert_eq!(candidate, index, "refusal spent delivery credit");
            }
        }
    }

    #[test]
    fn a_timed_out_read_ends_that_read_not_the_delivery_window() {
        let mut i = Index::default();
        apply(&mut i, open(1, 1, 100));
        apply(
            &mut i,
            Record::Read {
                until: 161,
                txid: [1; 32],
                generation: 1,
                at: 101,
                outbound: [2; 32],
                observation: 1,
                routes: 7,
            },
        );
        let e = i.episodes[&[1; 32]].clone();
        // The read's own sixty seconds pass without a relay majority.
        assert_eq!(e.deadline(), 1000, "the window keeps its original deadline");
        assert!(e.live(161));
        assert!(
            !e.needs_work(161),
            "a timed-out read is not retried by itself"
        );
        let saved = i.clone();
        assert!(
            i.absorb(
                &Record::Read {
                    until: 230,
                    txid: [1; 32],
                    generation: 1,
                    at: 170,
                    outbound: [2; 32],
                    observation: 2,
                    routes: 7
                },
                256
            )
            .is_none(),
            "the same outgoing set starts no second read"
        );
        assert_eq!(i, saved);
        // New local messages restart sending inside the same window only.
        i.publication_changed([1; 32]);
        assert!(i.episodes[&[1; 32]].needs_work(170));
        apply(
            &mut i,
            Record::Read {
                until: 231,
                txid: [1; 32],
                generation: 1,
                at: 171,
                outbound: [3; 32],
                observation: 2,
                routes: 7,
            },
        );
        assert_eq!(i.episodes[&[1; 32]].expires, 1000);
        assert!(!i.episodes[&[1; 32]].live(1000));
    }
    #[test]
    fn a_backward_clock_step_neither_refuses_actions_nor_grants_extra_time() {
        let mut i = Index::default();
        apply(
            &mut i,
            Record::Activated {
                generation: 1,
                at: 1000,
            },
        );
        apply(
            &mut i,
            Record::Opened {
                txid: [1; 32],
                generation: 2,
                incarnation: 1,
                action: Action::Approval,
                at: 1000,
            },
        );
        // The wall clock steps back 300 s. An explicit activation and a new local
        // action still succeed, each measured from the current clock.
        apply(
            &mut i,
            Record::Activated {
                generation: 3,
                at: 700,
            },
        );
        assert_eq!(i.activation.as_ref().unwrap().expires, 1600);
        apply(
            &mut i,
            Record::Opened {
                txid: [1; 32],
                generation: 4,
                incarnation: 1,
                action: Action::Resume,
                at: 700,
            },
        );
        assert_eq!(i.episodes[&[1; 32]].expires, 1600);
        // A payment closed for good does not come back through a clock change.
        apply(
            &mut i,
            Record::Stopped {
                txid: [1; 32],
                generation: 4,
                at: 701,
                reason: Stop::Closed,
            },
        );
        assert!(!i.episodes[&[1; 32]].live(701) && !i.renewable.contains(&[1; 32]));
    }
    #[test]
    fn explicit_read_deadline_survives_records_and_checkpoint_without_private_authority() {
        let mut journal = JournalIndex::empty();
        journal
            .absorb(Journal::SigningDelivery(open(1, 1, 100)))
            .unwrap();
        let read = Journal::SigningDelivery(Record::Read {
            txid: [1; 32],
            generation: 1,
            at: 101,
            outbound: [2; 32],
            observation: 1,
            routes: 7,
            until: 500,
        });
        assert!(read.authorization().is_none());
        let encoded = read.encode().unwrap();
        assert_eq!(Journal::decode(&encoded), Some(read.clone()));
        journal.absorb(Journal::decode(&encoded).unwrap()).unwrap();
        assert!(journal.authorizations.is_empty());
        let checkpoint = crate::store::journal_state::encode(&journal).unwrap();
        let restored = crate::store::journal_state::decode(&checkpoint).unwrap();
        assert_eq!(restored.signing_delivery, journal.signing_delivery);
        let original = restored.signing_delivery;
        assert!(original.episodes[&[1; 32]].reading(499));
        assert!(!original.episodes[&[1; 32]].reading(500));
        for at in [499, 500] {
            let mut candidate = original.clone();
            let accepted = candidate
                .absorb(
                    &Record::Checked {
                        txid: [1; 32],
                        generation: 1,
                        at,
                        outbound: [2; 32],
                        observation: 1,
                        processed: 3,
                    },
                    256,
                )
                .is_some();
            assert_eq!(accepted, at < 500);
            if !accepted {
                assert_eq!(candidate, original);
            }
        }
        for at in [102, 500] {
            let mut candidate = original.clone();
            assert!(
                candidate
                    .absorb(
                        &Record::Read {
                            txid: [1; 32],
                            generation: 1,
                            at,
                            outbound: [2; 32],
                            observation: 2,
                            routes: 7,
                            until: 900,
                        },
                        256
                    )
                    .is_none(),
                "same outgoing set renewed its original read"
            );
            assert_eq!(candidate, original);
        }
    }

    #[test]
    fn a_read_requires_its_original_deadline_within_the_delivery_episode() {
        let make = |until| Record::Read {
            txid: [1; 32],
            generation: 1,
            at: 101,
            outbound: [2; 32],
            observation: 1,
            routes: 7,
            until,
        };
        let read = make(161);
        let record = Journal::SigningDelivery(read.clone());
        assert_eq!(Journal::decode(&record.encode().unwrap()), Some(record));
        let mut missing = serde_json::to_value(&read).unwrap();
        missing["Read"].as_object_mut().unwrap().remove("until");
        assert!(serde_json::from_value::<Record>(missing).is_err());
        let mut original = Index::default();
        apply(&mut original, open(1, 1, 100));
        for until in [0, 101, 1001, u64::MAX] {
            let mut candidate = original.clone();
            assert!(candidate.absorb(&make(until), 256).is_none());
            assert_eq!(candidate, original);
        }
        let mut ending = original;
        apply(&mut ending, make(1000));
        assert!(ending.episodes[&[1; 32]].reading(999));
        assert!(!ending.episodes[&[1; 32]].reading(1000));
        assert_eq!(ending.episodes[&[1; 32]].expires, 1000);
    }

    #[test]
    fn signing_delivery_codec_is_current_canonical_and_not_a_signing_record() {
        let r = Journal::SigningDelivery(open(1, 1, 100));
        let bytes = r.encode().unwrap();
        assert_eq!(Journal::decode(&bytes), Some(r.clone()));
        assert!(r.authorization().is_none());
        for cut in 0..bytes.len() {
            assert!(Journal::decode(&bytes[..cut]).is_none());
        }
        let mut trailing = bytes.clone();
        trailing.push(b' ');
        assert!(Journal::decode(&trailing).is_none());
        let mut older = bytes;
        older[1] = 0;
        assert!(Journal::decode(&older).is_none());
    }

    /// A proven completion hands the payment to broadcasting for at most
    /// 120 seconds and never past the delivery window. The episode is live
    /// until that deadline and not after it, and only then can it be stopped
    /// as expired.
    #[test]
    fn the_broadcast_handoff_ends_two_minutes_after_completion_or_at_the_window_end() {
        let mut i = Index::default();
        apply(&mut i, open(1, 1, 100));
        apply(
            &mut i,
            Record::Broadcast {
                txid: [1; 32],
                generation: 1,
                at: 200,
            },
        );
        let e = i.episodes[&[1; 32]].clone();
        assert_eq!(
            e.phase,
            Phase::Broadcasting {
                until: 200 + BROADCAST_TIME
            }
        );
        assert_eq!(e.deadline(), 320, "the handoff has its own deadline");
        assert_eq!(e.expires, 1000, "the delivery window itself is unchanged");
        assert!(e.remaining <= 2 * FRAME, "only handoff credit is kept");
        assert!(
            !i.awaiting.contains(&[1; 32]),
            "a broadcasting payment holds no signing slot"
        );
        assert!(
            e.live(319) && e.needs_work(319),
            "the handoff runs until its deadline"
        );
        assert!(
            !e.live(320) && !e.needs_work(320),
            "the handoff ends at its deadline"
        );
        assert!(e.expired(320));
        let saved = i.clone();
        assert!(
            i.absorb(
                &Record::Stopped {
                    txid: [1; 32],
                    generation: 1,
                    at: 319,
                    reason: Stop::Expired,
                },
                256
            )
            .is_none(),
            "a live handoff cannot be stopped as expired"
        );
        assert_eq!(i, saved);
        apply(
            &mut i,
            Record::Stopped {
                txid: [1; 32],
                generation: 1,
                at: 320,
                reason: Stop::Expired,
            },
        );
        assert!(!i.episodes[&[1; 32]].running());
        assert_eq!(i.reserved, 0, "the handoff credit is returned");

        // A completion near the end of the window keeps the window's own end.
        apply(&mut i, open(2, 2, 100));
        apply(
            &mut i,
            Record::Broadcast {
                txid: [2; 32],
                generation: 2,
                at: 950,
            },
        );
        let late = &i.episodes[&[2; 32]];
        assert_eq!(late.phase, Phase::Broadcasting { until: 1000 });
        assert_eq!(late.deadline(), late.expires);
        assert!(
            late.live(999) && !late.live(1000),
            "the handoff never outlives the window"
        );
    }
}

#[cfg(test)]
mod settle_tests {
    use super::*;

    fn open(id: u8, generation: u64, at: u64, action: Action) -> Record {
        Record::Opened {
            txid: [id; 32],
            generation,
            incarnation: 1,
            action,
            at,
        }
    }

    /// S17: settlement drops running and stopped episodes, refunds them, and
    /// never rewinds the generation allocator.
    #[test]
    fn settlement_refunds_running_and_stopped_episodes_without_rewinding_generations() {
        let mut i = Index::default();
        i.absorb(&open(1, 1, 100, Action::Approval), 256).unwrap();
        i.absorb(&open(2, 2, 100, Action::Decline), 256).unwrap();
        i.absorb(
            &Record::Stopped {
                txid: [2; 32],
                generation: 2,
                at: 1000,
                reason: Stop::Expired,
            },
            256,
        )
        .unwrap();
        let generation = i.generation;
        i.settle([1; 32]).unwrap();
        i.settle([2; 32]).unwrap();
        i.settle([3; 32]).unwrap();
        assert!(i.valid());
        assert!(
            i.episodes.is_empty()
                && i.open.is_empty()
                && i.awaiting.is_empty()
                && i.renewable.is_empty()
        );
        assert_eq!(
            i.generation, generation,
            "generation is an allocator, never rewound"
        );
        assert_eq!(i.reserved, 0, "every episode's reservation returned");
    }
}
