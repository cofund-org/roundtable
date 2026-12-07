//! Wallet recovery has one range owner and independent head/range I/O slots.
//! Network completion creates candidates; only F3 acknowledgements install them.
use super::{
    event::Admitted,
    grammar::{PageEnd, SubscriptionId},
    recovery_state::*,
};
use crate::addressing::{Filter, FUTURE_BOUND_SECONDS};
use bitcoin::secp256k1::XOnlyPublicKey;
use std::collections::BTreeSet;

const PAGE: u32 = 32;
// Explicit finite observations share the normal request-rate and turn budgets,
// but amortize their fixed deadline over larger bounded range pages. Ordinary
// recovery, exact-ID retries and timestamp-boundary probes keep their sizes.
const OBSERVATION_PAGE: u32 = 128;
// This allowance belongs to the route, not each publisher or observation.
// A new goal cannot reset it and starve ordinary history or application retry.
const OBSERVATION_BURST: usize = roundtable_core::runtime::delivery::OBSERVATION_QUERY_BURST;
const MAX_PAGE: u32 = 256;
const HEAD_INTERVAL: u64 = 60;
// The live subscription is already receiving. A full publisher head still checks
// for missing notifications, independently of scheduled overlap and deep audits.
const QUIET_HEAD_INTERVAL: u64 = 3 * HEAD_INTERVAL;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Purpose {
    Head,
    PresentHead,
    Walk,
    Audit,
    Retry,
    Repair,
    Observation,
}
#[derive(Clone, Debug)]
struct Query {
    publisher: usize,
    purpose: Purpose,
    since: u64,
    until: u64,
    limit: u32,
    observed: u64,
    ids: Vec<[u8; 32]>,
    epoch: u64,
    goal_episode: u64,
    work_purpose: Option<Purpose>,
}
#[derive(Clone, Debug)]
struct Page {
    subscription: Option<SubscriptionId>,
    query: Query,
    events: Vec<Head>,
    handled: BTreeSet<[u8; 32]>,
    malformed: bool,
    overflow: bool,
    more: bool,
    finish: bool,
    auth: bool,
    local_interrupt: bool,
    written: Option<u64>,
}
impl Page {
    fn uncertain(&self) -> bool {
        self.malformed || self.overflow || self.auth || (self.more && self.events.is_empty())
    }
}
#[derive(Clone, Debug)]
struct Active {
    subscription: SubscriptionId,
    pages: Vec<Page>,
}
#[derive(Clone, Debug)]
struct Publisher {
    // The last applied cut. Scheduling can mutate checkpoint.state before
    // the next page is resolved, including starting a new observation.
    applied: std::sync::Arc<State>,
    checkpoint: RecoveryCheckpoint,
    restore_pending: bool,
    closed: Vec<Page>,
    live: Vec<Head>,
    live_overflow: Option<Range>,
    bridge: Option<Range>,
    head_at: u64,
    present_head: bool,
    next_class: usize,
    receipt: u64,
    /// Earliest actual flush of a finite page for this publisher in this
    /// process. Process-local write evidence, never persisted.
    first_written: Option<u64>,
}

/// A bounded candidate includes the exact page and prior processing outcomes.
/// Resolving it does not mutate transport or durable progress.
#[derive(Clone, Debug)]
pub struct RecoveryCandidate {
    applied: std::sync::Arc<State>,
    checkpoint: RecoveryCheckpoint,
    restore_pending: bool,
    receipt: u64,
    pages: Vec<Page>,
    live: Vec<Head>,
    live_overflow: Option<Range>,
    bridge: Option<Range>,
    floor: u64,
    now: u64,
}
impl RecoveryCandidate {
    /// IDs whose application outcomes are required by this candidate.
    pub fn event_ids(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.pages
            .iter()
            .flat_map(|p| p.events.iter().map(|e| e.id))
            .chain(self.live.iter().map(|e| e.id))
    }
    /// Resolve with explicit accepted, already handled, and permanent-rejection
    /// outcomes. Every other ID remains a scoped retry obligation.
    pub fn resolve(&self, handled: &BTreeSet<[u8; 32]>, retry_at: u64) -> RecoveryCheckpoint {
        let mut cp = self.checkpoint.clone();
        release_handled(&mut cp.state, handled);
        if let Some(repair) = &mut cp.state.repair {
            release_handled(&mut repair.work, handled);
        }
        if let Some(goal) = &mut cp.state.observation {
            release_handled(&mut goal.work, handled);
        }
        for page in &self.pages {
            apply_page(&mut cp.state, page, handled, self.floor, self.now, retry_at);
        }
        for event in &self.live {
            if !handled.contains(&event.id) {
                defer(&mut cp.state, *event, retry_at);
            }
        }
        if let Some(r) = &self.live_overflow {
            add_range(&mut cp.state.queued, r.clone());
        }
        if let Some(r) = &self.bridge {
            add_range(&mut cp.state.queued, r.clone());
        }
        settle_work(&mut cp.state, self.floor);
        // The receipt orders concurrent in-memory cuts. An unchanged head
        // proves this open transport is current but advances no durable
        // coverage. Persist its observation time with the next real change.
        let observed = cp.state.observed;
        cp.state.observed = self.applied.observed;
        cp.state.receipt = self.applied.receipt;
        if self.restore_pending || cp.state != *self.applied {
            cp.revision = cp.revision.saturating_add(1);
        }
        cp.state.observed = observed;
        cp.state.receipt = self.receipt;
        cp
    }
    pub(crate) fn changed(&self, cp: &RecoveryCheckpoint) -> bool {
        cp.revision != self.checkpoint.revision
    }
}

pub(crate) struct IncrementalRecovery {
    publishers: Vec<Publisher>,
    floor: u64,
    margin: u64,
    kind: u16,
    head: Option<Active>,
    range: Option<Active>,
    next_publisher: usize,
    next_observation_publisher: usize,
    observation_turns: usize,
    next_head_publisher: usize,
    single_heads: bool,
    last_live: Option<(SubscriptionId, u64)>,
    live_pending: bool,
    live_reinstall: bool,
    observation_enabled: bool,
}
impl IncrementalRecovery {
    pub fn new(
        authors: &[XOnlyPublicKey],
        url: &str,
        floor: u64,
        margin: u64,
        kind: u16,
        now: u64,
    ) -> Self {
        Self::new_for_plane(authors, url, floor, margin, kind, now, "table")
    }
    pub fn new_for_plane(
        authors: &[XOnlyPublicKey],
        url: &str,
        floor: u64,
        margin: u64,
        kind: u16,
        now: u64,
        plane: &str,
    ) -> Self {
        let keys: Vec<_> = authors.iter().map(XOnlyPublicKey::serialize).collect();
        let digest = scope_for_route(&[0; 32], plane, &keys, kind, floor, url);
        Self {
            publishers: keys
                .into_iter()
                .map(|publisher| Publisher {
                    applied: std::sync::Arc::new(State::new(floor)),
                    checkpoint: RecoveryCheckpoint {
                        plane: plane.into(),
                        relay: url.to_owned(),
                        publisher,
                        scope: digest,
                        floor,
                        revision: 0,
                        state: State::new(floor),
                    },
                    restore_pending: false,
                    closed: vec![],
                    live: vec![],
                    live_overflow: None,
                    bridge: None,
                    head_at: now,
                    present_head: false,
                    next_class: 0,
                    receipt: 0,
                    first_written: None,
                })
                .collect(),
            floor,
            margin,
            kind,
            head: None,
            range: None,
            next_publisher: 0,
            next_observation_publisher: 0,
            observation_turns: 0,
            next_head_publisher: 0,
            single_heads: false,
            last_live: None,
            live_pending: false,
            live_reinstall: false,
            observation_enabled: false,
        }
    }
    pub fn bind(&mut self, wallet: &[u8; 32], saved: &[RecoveryCheckpoint], now: u64) {
        let authors: Vec<_> = self
            .publishers
            .iter()
            .map(|p| p.checkpoint.publisher)
            .collect();
        for p in &mut self.publishers {
            let digest = scope_for_route(
                wallet,
                &p.checkpoint.plane,
                &authors,
                self.kind,
                self.floor,
                &p.checkpoint.relay,
            );
            p.checkpoint.scope = digest;
            if let Some(cp) = saved.iter().find(|cp| {
                cp.scope == digest
                    && cp.plane == p.checkpoint.plane
                    && cp.relay == p.checkpoint.relay
                    && cp.publisher == p.checkpoint.publisher
                    && cp.floor == self.floor
                    && cp.state.valid(self.floor)
            }) {
                p.applied = std::sync::Arc::new(cp.state.clone());
                p.checkpoint = cp.clone();
                p.checkpoint.state.restore_clock(now, self.floor);
                // Observation receipts are process/owner-bound; a reopen never
                // inherits a previous process's actual-write witness.
                p.checkpoint.state.observation = None;
                if p.checkpoint.state.barrier && p.checkpoint.state.repair.is_none() {
                    begin_repair(&mut p.checkpoint.state, self.floor, now);
                    p.restore_pending = true;
                }
            }
        }
    }
    pub fn ready(&self, head: bool, now: u64) -> bool {
        if head {
            self.head.is_none()
                && self
                    .publishers
                    .iter()
                    .any(|p| p.closed.is_empty() && p.head_at <= now)
        } else {
            self.range.is_none()
                && self.publishers.iter().any(|p| {
                    p.closed.is_empty()
                        && range_due(&p.checkpoint.state, now, self.observation_enabled)
                })
        }
    }
    /// Scheduling classification comes from the installed exact query, never
    /// from a caller's filter size or the mere existence of an observation.
    pub(crate) fn observation_request(&self, subscription: SubscriptionId, episode: u64) -> bool {
        self.range.as_ref().is_some_and(|active| {
            active.subscription == subscription
                && !active.pages.is_empty()
                && active.pages.iter().all(|page| {
                    page.query.purpose == Purpose::Observation && page.query.goal_episode == episode
                })
        })
    }

    pub(crate) fn ready_with_priority(&self, head: bool, now: u64, episode: Option<u64>) -> bool {
        self.ready(head, now) && (head || !self.waiting_for_observation_receipt(episode, now))
    }

    fn waiting_for_observation_receipt(&self, episode: Option<u64>, now: u64) -> bool {
        let Some(episode) = episode.filter(|episode| *episode != 0) else {
            return false;
        };
        if !self.observation_enabled || self.observation_turns >= OBSERVATION_BURST {
            // The ordinary fairness grant is still owed after eight queries.
            return false;
        }
        let mut waiting = false;
        for publisher in &self.publishers {
            let Some(goal) = &publisher.checkpoint.state.observation else {
                continue;
            };
            if work_due(&goal.work, now) {
                if publisher.closed.is_empty() {
                    return false; // Another observation page can use the slot.
                }
                waiting |= goal.request.episode == episode;
            }
        }
        // A short local commit must not put a second ordinary network request
        // ahead of the original observation. The caller's bounded priority
        // expires independently; neither a remote retry nor an obsolete goal
        // can hold this slot. Closed pages still require their real F3 receipt.
        waiting
    }

    /// Install before sending; even a failed write leaves a retry obligation.
    #[cfg(test)]
    pub fn start(&mut self, head: bool, sub: SubscriptionId, now: u64) -> Option<String> {
        self.start_with_priority(head, sub, now, None)
    }

    pub(crate) fn start_with_priority(
        &mut self,
        head: bool,
        sub: SubscriptionId,
        now: u64,
        episode: Option<u64>,
    ) -> Option<String> {
        if !self.ready_with_priority(head, now, episode) {
            return None;
        }
        let mut queries = vec![];
        if head {
            let first = self.next_head_publisher;
            for offset in 0..self.publishers.len() {
                let i = (first + offset) % self.publishers.len();
                let p = &mut self.publishers[i];
                if p.closed.is_empty() && p.head_at <= now {
                    queries.push(Query {
                        publisher: i,
                        purpose: if p.present_head {
                            Purpose::PresentHead
                        } else {
                            Purpose::Head
                        },
                        since: self.floor,
                        until: if p.present_head {
                            now
                        } else {
                            now.saturating_add(FUTURE_BOUND_SECONDS)
                        },
                        limit: 1,
                        observed: now,
                        ids: vec![],
                        epoch: 0,
                        goal_episode: 0,
                        work_purpose: None,
                    });
                    p.head_at = now.saturating_add(HEAD_INTERVAL);
                    // A queued query may wait longer than its polling period.
                    // Rotate independently of clocks so an overdue first
                    // author cannot monopolize the single-filter fallback.
                    self.next_head_publisher = (i + 1) % self.publishers.len();
                    if self.single_heads {
                        break;
                    }
                }
            }
        } else {
            let prefer_observation = self.observation_turns < OBSERVATION_BURST;
            for observation in [prefer_observation, !prefer_observation] {
                if let Some(query) = self.next_range_query(observation, now) {
                    queries.push(query);
                    break;
                }
            }
        }
        if queries.is_empty() {
            return None;
        }
        #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!(
                "Tally history start id={sub:?} now={now} queries={:?}",
                queries
                    .iter()
                    .map(|q| (q.publisher, q.purpose, q.goal_episode, q.work_purpose))
                    .collect::<Vec<_>>()
            );
        }
        let filters: Vec<_> = queries
            .iter()
            .map(|q| {
                Filter::by_author(
                    XOnlyPublicKey::from_slice(&self.publishers[q.publisher].checkpoint.publisher)
                        .expect("validated key"),
                )
                .kind(self.kind)
                .since(q.since)
                .until(q.until)
                .limit(q.limit)
                .ids(q.ids.clone())
                .to_string()
            })
            .collect();
        let active = Active {
            subscription: sub,
            pages: queries
                .into_iter()
                .map(|query| Page {
                    subscription: Some(sub),
                    query,
                    events: vec![],
                    handled: BTreeSet::new(),
                    malformed: false,
                    overflow: false,
                    more: false,
                    finish: false,
                    auth: false,
                    local_interrupt: false,
                    written: None,
                })
                .collect(),
        };
        if head {
            self.head = Some(active);
        } else {
            self.range = Some(active);
        }
        Some(filters.join(","))
    }

    fn next_range_query(&mut self, observation: bool, now: u64) -> Option<Query> {
        if observation && !self.observation_enabled {
            return None;
        }
        let next = if observation {
            self.next_observation_publisher
        } else {
            self.next_publisher
        };
        for offset in 0..self.publishers.len() {
            let index = (next + offset) % self.publishers.len();
            let publisher = &mut self.publishers[index];
            if !publisher.closed.is_empty() {
                continue;
            }
            let query = if observation {
                publisher
                    .checkpoint
                    .state
                    .observation
                    .as_mut()
                    .and_then(|goal| {
                        let mut query = work_query(
                            &mut goal.work,
                            index,
                            goal.epoch,
                            Purpose::Observation,
                            self.floor,
                            now,
                        )?;
                        query.goal_episode = goal.request.episode;
                        Some(query)
                    })
            } else {
                next_range(publisher, index, self.floor, self.margin, now)
            };
            if let Some(query) = query {
                if observation {
                    self.next_observation_publisher = (index + 1) % self.publishers.len();
                    self.observation_turns = (self.observation_turns + 1).min(OBSERVATION_BURST);
                } else {
                    self.next_publisher = (index + 1) % self.publishers.len();
                    self.observation_turns = 0;
                }
                return Some(query);
            }
        }
        None
    }
    pub fn received(&mut self, sub: SubscriptionId, event: &Admitted) -> bool {
        let active = self
            .head
            .iter_mut()
            .chain(self.range.iter_mut())
            .find(|a| a.subscription == sub);
        if let Some(active) = active {
            let Some(page) = active.pages.iter_mut().find(|page| {
                self.publishers[page.query.publisher].checkpoint.publisher
                    == event.author.serialize()
            }) else {
                for page in &mut active.pages {
                    page.malformed = true;
                }
                return false;
            };
            if event.created_at < page.query.since
                || event.created_at > page.query.until
                || (!page.query.ids.is_empty() && !page.query.ids.contains(&event.id))
            {
                page.malformed = true;
                return false;
            }
            if !page.events.iter().any(|e| e.id == event.id) {
                if page.events.len() >= page.query.limit as usize {
                    page.overflow = true;
                    return false;
                }
                page.events.push(Head {
                    id: event.id,
                    at: event.created_at,
                });
            }
        } else {
            self.received_live(event);
        }
        true
    }
    /// Live traffic, including an event a relay sent after ending the page it
    /// answered. It is owed to its author's next walk and never counts
    /// against a page's limit.
    pub fn received_live(&mut self, event: &Admitted) {
        if let Some(p) = self
            .publishers
            .iter_mut()
            .find(|p| p.checkpoint.publisher == event.author.serialize())
        {
            if !p.live.iter().any(|e| e.id == event.id) {
                if p.applied.anchor.is_none_or(|head| head.id != event.id) {
                    p.head_at = p
                        .head_at
                        .min(p.applied.observed.saturating_add(HEAD_INTERVAL));
                }
                if p.live.len() < MAX_DEFERRED {
                    p.live.push(Head {
                        id: event.id,
                        at: event.created_at,
                    });
                } else if let Some(r) = &mut p.live_overflow {
                    r.since = r.since.min(event.created_at);
                    r.until = r.until.max(event.created_at);
                } else {
                    p.live_overflow = Some(Range {
                        since: event.created_at,
                        until: event.created_at,
                        retry_at: 0,
                    });
                }
            }
        }
    }
    pub fn malformed(&mut self, sub: Option<SubscriptionId>) {
        for active in self.head.iter_mut().chain(self.range.iter_mut()) {
            if sub.is_none_or(|s| s == active.subscription) {
                for p in &mut active.pages {
                    p.malformed = true;
                }
            }
        }
    }
    pub fn finished(&mut self, end: PageEnd, now: u64) {
        let slot = if self
            .head
            .as_ref()
            .is_some_and(|a| a.subscription == end.subscription)
        {
            &mut self.head
        } else if self
            .range
            .as_ref()
            .is_some_and(|a| a.subscription == end.subscription)
        {
            &mut self.range
        } else {
            return;
        };
        let active = slot.take().expect("matched request");
        // A batched EOSE describes the union. A capped nonempty author can
        // explain `more`; it is not evidence of a gap in every empty author.
        // Heads are only change detectors: initial coverage still uses ranges.
        let shared_more =
            active.pages.len() > 1 && active.pages.iter().any(|p| !p.events.is_empty());
        for mut page in active.pages {
            page.more = end.more && !(shared_more && page.events.is_empty());
            page.auth = end.auth;
            page.finish = end.finish && !end.more;
            let p = &mut self.publishers[page.query.publisher];
            if page.query.purpose == Purpose::Head
                && page.events.iter().any(|e| e.at > page.query.observed)
            {
                p.present_head = true;
                p.head_at = now;
            } else if page.query.purpose == Purpose::PresentHead {
                p.present_head = false;
            }
            #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally history finish id={:?} at={now} publisher={} purpose={:?} goal={} epoch={} events={} malformed={} overflow={} more={} auth={} finish={} written={:?}",
                    end.subscription, page.query.publisher, page.query.purpose, page.query.goal_episode,
                    page.query.epoch, page.events.len(), page.malformed, page.overflow, page.more,
                    page.auth, page.finish, page.written);
            }
            p.receipt = p.receipt.saturating_add(1);
            p.closed.push(page);
        }
    }
    pub fn interrupted(&mut self, sub: Option<SubscriptionId>, now: u64, refused: bool) {
        for slot in [&mut self.head, &mut self.range] {
            if slot
                .as_ref()
                .is_some_and(|a| sub.is_none_or(|s| a.subscription == s))
            {
                let active = slot.take().expect("matched request");
                let fallback = refused && active.pages.len() > 1;
                if fallback {
                    self.single_heads = true;
                }
                for mut page in active.pages {
                    page.malformed = true;
                    let p = &mut self.publishers[page.query.publisher];
                    if matches!(page.query.purpose, Purpose::Head | Purpose::PresentHead) {
                        // Only a rejected batch gets an immediate capability
                        // fallback. Repeated individual refusals must leave
                        // other publishers their turn and avoid a retry loop.
                        p.head_at = now.saturating_add(if fallback { 1 } else { 60 });
                    }
                    p.receipt = p.receipt.saturating_add(1);
                    p.closed.push(page);
                }
            }
        }
        for publisher in &mut self.publishers {
            for page in &mut publisher.closed {
                if sub.is_none_or(|sub| page.subscription == Some(sub))
                    && page.written.is_none()
                    && matches!(page.query.purpose, Purpose::Repair | Purpose::Observation)
                {
                    page.local_interrupt = true;
                }
            }
        }
    }
    /// Local retirement leaves the frozen walk and explicit application IDs
    /// owed, without charging a relay failure or a fifteen-minute audit gap.
    pub fn interrupted_locally(&mut self, sub: Option<SubscriptionId>, now: u64) {
        for slot in [&mut self.head, &mut self.range] {
            if slot
                .as_ref()
                .is_some_and(|a| sub.is_none_or(|s| s == a.subscription))
            {
                for mut page in slot.take().expect("matched request").pages {
                    page.local_interrupt = true;
                    let p = &mut self.publishers[page.query.publisher];
                    if matches!(page.query.purpose, Purpose::Head | Purpose::PresentHead) {
                        p.head_at = now;
                    }
                    p.receipt = p.receipt.saturating_add(1);
                    p.closed.push(page);
                }
            }
        }
        for publisher in &mut self.publishers {
            for page in &mut publisher.closed {
                if sub.is_none_or(|sub| page.subscription == Some(sub))
                    && page.written.is_none()
                    && matches!(page.query.purpose, Purpose::Repair | Purpose::Observation)
                {
                    page.local_interrupt = true;
                }
            }
        }
    }
    pub fn invalidate(&mut self, now: u64) {
        // AUTH invalidates coverage, not a network timeout. Retain admitted
        // bodies but let the explicit full repair own their history obligation.
        self.interrupted_locally(None, now);
        for p in &mut self.publishers {
            if let Some(goal) = &mut p.checkpoint.state.observation {
                if !work_complete(&goal.work) {
                    restart_goal(goal, self.floor);
                }
            }
            if p.closed.iter().any(|page| page.auth) {
                continue;
            }
            // This state can only become durable in the next F3 candidate.
            let q = Query {
                publisher: 0,
                purpose: Purpose::Head,
                since: self.floor,
                until: now,
                limit: 1,
                observed: now,
                ids: vec![],
                epoch: 0,
                goal_episode: 0,
                work_purpose: None,
            };
            p.receipt = p.receipt.saturating_add(1);
            p.closed.push(Page {
                subscription: None,
                query: q,
                events: vec![],
                handled: BTreeSet::new(),
                malformed: true,
                overflow: false,
                more: false,
                finish: false,
                auth: true,
                local_interrupt: false,
                written: None,
            });
            p.head_at = now;
        }
    }
    /// A finite goal uses the same range slot and never moves its fixed cut.
    pub fn begin_observation(&mut self, episode: u64, requested_at: u64, until: u64) {
        if episode == 0 || until < self.floor {
            return;
        }
        self.observation_enabled = true;
        let request = ObservationRequest {
            episode,
            requested_at,
            until,
        };
        for p in &mut self.publishers {
            let state = &mut p.checkpoint.state;
            if state.observation.as_ref().is_some_and(|goal| {
                goal.request.episode == episode
                    || goal
                        .successor
                        .as_ref()
                        .is_some_and(|next| next.episode == episode)
            }) {
                continue;
            }
            p.head_at = p.head_at.min(requested_at.saturating_add(HEAD_INTERVAL));
            p.receipt = p.receipt.saturating_add(1);
            match &mut state.observation {
                Some(goal) if !work_complete(&goal.work) => goal.successor = Some(request.clone()),
                _ => state.observation = Some(new_goal(request.clone(), self.floor)),
            }
        }
    }
    pub fn can_replace_observation(&self, until: u64) -> bool {
        until >= self.floor
            && self.publishers.iter().all(|p| {
                p.checkpoint
                    .state
                    .observation
                    .as_ref()
                    .is_none_or(|g| g.epoch < u64::MAX)
            })
    }
    /// Local payment action: replace only the observation cut. Ordinary
    /// coverage/deferred history is untouched. A new epoch rejects old pages
    /// even when a restored caller reused the same local episode number.
    pub fn replace_observation(&mut self, episode: u64, requested_at: u64, until: u64) -> bool {
        if episode == 0 || until < self.floor || !self.can_replace_observation(until) {
            return false;
        }
        self.observation_enabled = true;
        let request = ObservationRequest {
            episode,
            requested_at,
            until,
        };
        for p in &mut self.publishers {
            let epoch = p
                .checkpoint
                .state
                .observation
                .as_ref()
                .map_or(1, |g| g.epoch + 1);
            let mut goal = new_goal(request.clone(), self.floor);
            goal.epoch = epoch;
            p.checkpoint.state.observation = Some(goal);
            p.receipt = p.receipt.saturating_add(1);
        }
        true
    }

    /// Stop scheduling this process-local goal without erasing its epoch or
    /// the ordinary history debt learned while reading it. The courier retires
    /// the current wire request. A fresh replacement advances the retained
    /// epoch, so even a late committed page cannot complete its successor.
    pub fn interrupt_observation(&mut self) {
        self.observation_enabled = false;
    }

    /// A native test may pause on the final publisher's genuine empty page.
    /// This inspects the existing request and committed work; it creates none.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_last_observation_query(&self, episode: u64) -> Option<SubscriptionId> {
        let active = self.range.as_ref()?;
        if active.pages.len() != 1 {
            return None;
        }
        let page = &active.pages[0];
        let q = &page.query;
        if q.purpose != Purpose::Observation
            || q.goal_episode != episode
            || q.work_purpose != Some(Purpose::Walk)
            || !page.events.is_empty()
        {
            return None;
        }
        self.publishers
            .iter()
            .enumerate()
            .all(|(index, p)| {
                p.checkpoint.state.observation.as_ref().is_some_and(|goal| {
                    goal.request.episode == episode
                        && if index == q.publisher {
                            goal.epoch == q.epoch
                                && goal.work.gaps.is_empty()
                                && goal.work.queued.is_empty()
                                && goal.work.deferred.is_empty()
                        } else {
                            work_complete(&goal.work)
                        }
                })
            })
            .then_some(active.subscription)
    }

    /// Only F3-applied pages for this fixed goal count; maintenance is separate.
    pub fn observation_complete(&self, episode: u64) -> bool {
        self.observation_enabled
            && !self.publishers.is_empty()
            && self.publishers.iter().all(|p| {
                p.checkpoint.state.observation.as_ref().is_some_and(|goal| {
                    goal.request.episode == episode && work_complete(&goal.work)
                })
            })
    }
    /// Completion provenance, after every publisher's finite receipt is applied.
    pub fn observation_explicit_finish(&self, episode: u64) -> Option<bool> {
        self.observation_complete(episode).then(|| {
            self.publishers.iter().all(|p| {
                p.checkpoint
                    .state
                    .observation
                    .as_ref()
                    .is_some_and(|goal| goal.explicit_finish)
            })
        })
    }
    /// Lost pre-completion input restarts the same cut, never its UI deadline.
    pub fn invalidate_observation(&mut self, episode: u64) {
        for p in &mut self.publishers {
            if let Some(goal) = &mut p.checkpoint.state.observation {
                if goal.request.episode == episode {
                    restart_goal(goal, self.floor);
                    p.receipt = p.receipt.saturating_add(1);
                }
            }
        }
    }
    /// Opt-in process diagnostics: only closed categories, counters and times.
    /// Never print event bodies, publisher keys, relay URLs or deferred IDs.
    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
    pub(crate) fn trace_observation(&self, episode: u64, route: usize, now: u64) {
        for (publisher, p) in self.publishers.iter().enumerate() {
            let goal = p.checkpoint.state.observation.as_ref();
            let work = goal.map(|g| g.work.as_ref());
            eprintln!("Tally history progress at={now} route={route} publisher={publisher} requested={episode} class_cursor={} observation_turns={} enabled={} goal={:?} epoch={:?} complete={} closed={} live={} head={} range={} receipt={} committed={} initialized={:?} barrier={:?} deferred={:?} gaps={:?} queued={:?} retry={:?} network_retry={:?} cap={:?} walk={:?}",
                p.next_class, self.observation_turns, self.observation_enabled, goal.map(|g| g.request.episode), goal.map(|g| g.epoch),
                work.is_some_and(work_complete), p.closed.len(), p.live.len(), self.head.is_some(),
                self.range.is_some(), p.receipt, p.checkpoint.state.receipt,
                work.map(|w| w.initialized), work.map(|w| w.barrier), work.map(|w| w.deferred.len()),
                work.map(|w| w.gaps.len()), work.map(|w| w.queued.len()), work.map(|w| w.retry_at),
                work.map(|w| w.network_retry_at), work.map(|w| w.cap),
                work.and_then(|w| w.walk.as_ref()).map(|w| (w.floor, w.upper, w.until, w.limit, w.boundary)));
        }
    }

    /// Queue admission is not write evidence. Called for the exact actual flush.
    pub fn request_written(&mut self, sub: SubscriptionId, now: u64) {
        for publisher in &mut self.publishers {
            for page in &mut publisher.closed {
                if page.subscription == Some(sub) && page.written.is_none() {
                    page.written = Some(now);
                    publisher.receipt = publisher.receipt.saturating_add(1);
                    publisher.first_written =
                        Some(publisher.first_written.map_or(now, |w| w.min(now)));
                }
            }
        }
        for active in self.head.iter_mut().chain(self.range.iter_mut()) {
            if active.subscription == sub {
                for page in &mut active.pages {
                    page.written.get_or_insert(now);
                    let p = &mut self.publishers[page.query.publisher];
                    p.first_written = Some(p.first_written.map_or(now, |w| w.min(now)));
                }
            }
        }
    }
    pub fn reconnect(&mut self, now: u64) {
        // A retired connection/request generation needs one new listener even
        // while optional history remains uncertified. Retain the previous
        // installation time so its actual replacement still owes a bridge.
        self.live_reinstall = self.last_live.is_some();
        for p in &mut self.publishers {
            p.head_at = now;
        }
    }
    /// A queued listener proves no handoff coverage. During a finite snapshot
    /// do not repeatedly reinstall it: at cap one that would displace each
    /// bridge page and move the target forever. A retired transport/auth
    /// generation gets one replacement without certifying its old history.
    /// Its next installation starts
    /// a new snapshot using the retained previous installation lower bound.
    pub fn can_open_live(&self) -> bool {
        self.last_live.is_none() || self.live_reinstall || self.history_complete()
    }
    pub fn live_queued(&mut self) {
        self.live_pending = true;
    }
    pub fn live_written(&mut self, id: SubscriptionId, now: u64) {
        if self.last_live.is_some_and(|(previous, _)| previous == id) {
            return;
        }
        self.live_reinstall = false;
        let upper = now.max(self.floor);
        // Earliest observation of a finite page that has not yet been
        // flushed (or not before this listener): its snapshot is taken after
        // the listener, but its frozen upper bound may precede it.
        let mut pending: Vec<Option<u64>> = vec![None; self.publishers.len()];
        for page in self
            .head
            .iter()
            .chain(self.range.iter())
            .flat_map(|a| a.pages.iter())
            .chain(self.publishers.iter().flat_map(|p| p.closed.iter()))
        {
            if page.written.is_none_or(|w| w > upper) && page.query.observed < upper {
                let slot = &mut pending[page.query.publisher];
                *slot = Some(slot.map_or(page.query.observed, |o| o.min(page.query.observed)));
            }
        }
        for (i, p) in self.publishers.iter_mut().enumerate() {
            // A replacement listener bridges from its predecessor. A first
            // listener bridges only history this process read before it was
            // installed. Restored coverage needs no blanket re-read: a new
            // wrap advances its publisher's head, and the persisted overlap
            // audit owns anything below an unchanged head.
            let basis = match self.last_live {
                Some((_, at)) => Some(at),
                None => p.first_written.filter(|written| *written <= upper),
            };
            let lower = match basis {
                Some(at) => at.min(upper).saturating_sub(self.margin).max(self.floor),
                None => match pending[i] {
                    Some(observed) => observed.max(self.floor),
                    None => continue,
                },
            };
            let range = Range {
                since: lower,
                until: upper,
                retry_at: now,
            };
            if let Some(pending) = &mut p.bridge {
                pending.since = pending.since.min(range.since);
                pending.until = pending.until.max(range.until);
                pending.retry_at = pending.retry_at.min(range.retry_at);
            } else {
                p.bridge = Some(range);
            }
        }
        // Whole-second wall/monotonic conversion may round the upper estimate
        // one second after the actual flush. Reuse its lower end next time.
        self.last_live = Some((id, upper.saturating_sub(1)));
        self.live_pending = false;
    }
    pub fn candidates(&self, now: u64) -> Vec<RecoveryCandidate> {
        self.publishers
            .iter()
            .filter(|p| {
                p.restore_pending
                    || !p.closed.is_empty()
                    || !p.live.is_empty()
                    || p.live_overflow.is_some()
                    || p.bridge.is_some()
            })
            .map(|p| RecoveryCandidate {
                applied: p.applied.clone(),
                checkpoint: p.checkpoint.clone(),
                restore_pending: p.restore_pending,
                receipt: p.receipt,
                pages: p.closed.clone(),
                live: p.live.clone(),
                live_overflow: p.live_overflow.clone(),
                bridge: p.bridge.clone(),
                floor: self.floor,
                now,
            })
            .collect()
    }
    pub fn committed(&mut self, checkpoints: &[RecoveryCheckpoint], handled: &BTreeSet<[u8; 32]>) {
        for cp in checkpoints {
            if let Some(p) = self.publishers.iter_mut().find(|p| {
                p.checkpoint.relay == cp.relay
                    && p.checkpoint.plane == cp.plane
                    && p.checkpoint.scope == cp.scope
                    && p.checkpoint.publisher == cp.publisher
                    && (cp.revision == p.checkpoint.revision
                        || cp.revision == p.checkpoint.revision + 1)
            }) {
                // Only a complete, unchanged, applied publisher head on this live
                // connection earns the longer polling interval. This changes no
                // checkpoint, range, barrier or explicit observation deadline.
                if cp.revision == p.checkpoint.revision
                    && cp.state.receipt == p.receipt
                    && !self.live_pending
                    && !self.live_reinstall
                    && !cp.state.barrier
                    && work_complete(&cp.state)
                    && cp.state.future.is_none()
                    && cp
                        .state
                        .repair
                        .as_ref()
                        .is_none_or(|r| work_complete(&r.work))
                    && cp
                        .state
                        .observation
                        .as_ref()
                        .is_none_or(|o| work_complete(&o.work))
                {
                    if let Some(written) = p
                        .closed
                        .iter()
                        .filter(|page| {
                            page.query.purpose == Purpose::Head
                                && !page.uncertain()
                                && !page.local_interrupt
                                && !page.more
                        })
                        .filter_map(|page| page.written)
                        .find(|at| self.last_live.is_some_and(|(_, start)| *at >= start))
                    {
                        p.head_at = p.head_at.max(written.saturating_add(QUIET_HEAD_INTERVAL));
                    }
                }
                // A candidate captured before a later installation cannot
                // erase its enlarged gap. Only a committed covering range
                // acknowledges this exact pending obligation.
                if p.bridge.as_ref().is_some_and(|bridge| {
                    cp.state
                        .queued
                        .iter()
                        .any(|range| range.since <= bridge.since && range.until >= bridge.until)
                }) {
                    p.bridge = None;
                }
                let newer_goal = p
                    .checkpoint
                    .state
                    .observation
                    .as_ref()
                    .filter(|current| {
                        cp.state.receipt != p.receipt
                            && cp.state.observation.as_ref().is_none_or(|saved| {
                                saved.request.episode != current.request.episode
                                    || saved.epoch != current.epoch
                            })
                    })
                    .cloned();
                p.applied = std::sync::Arc::new(cp.state.clone());
                p.checkpoint = cp.clone();
                if let Some(goal) = newer_goal {
                    p.checkpoint.state.observation = Some(goal);
                }
                p.restore_pending = false;
                for page in &mut p.closed {
                    page.handled.extend(
                        page.events
                            .iter()
                            .filter(|event| handled.contains(&event.id))
                            .map(|event| event.id),
                    );
                }
                p.live.retain(|event| !handled.contains(&event.id));
                if cp.state.receipt == p.receipt {
                    p.closed.retain(|page| {
                        if page.written.is_some() || page.local_interrupt || page.malformed {
                            return false;
                        }
                        match page.query.purpose {
                            Purpose::Repair => p
                                .checkpoint
                                .state
                                .repair
                                .as_ref()
                                .is_some_and(|repair| repair.epoch == page.query.epoch),
                            Purpose::Observation => {
                                p.checkpoint.state.observation.as_ref().is_some_and(|goal| {
                                    goal.epoch == page.query.epoch
                                        && goal.request.episode == page.query.goal_episode
                                })
                            }
                            _ => false,
                        }
                    });
                    p.live.clear();
                    p.live_overflow = None;
                }
            }
        }
        // Page bodies can arrive over many F3 turns. Preserve explicit outcomes
        // in this bounded page instead of depending on a later seen-cache read.
        for a in self.head.iter_mut().chain(self.range.iter_mut()) {
            for p in &mut a.pages {
                for e in &p.events {
                    if handled.contains(&e.id) {
                        p.handled.insert(e.id);
                    }
                }
            }
        }
    }
    pub fn unresolved(&self) -> usize {
        self.publishers
            .iter()
            .map(|p| {
                p.checkpoint.state.gaps.len()
                    + usize::from(p.checkpoint.state.barrier)
                    + usize::from(!p.checkpoint.state.deferred.is_empty())
            })
            .sum()
    }
    pub fn live_installed(&self) -> bool {
        self.last_live.is_some()
    }
    pub fn complete(&self) -> bool {
        !self.live_pending && !self.live_reinstall && self.history_complete()
    }
    pub(crate) fn history_observed_since(&self, since: u64) -> bool {
        self.history_complete() && self.publishers.iter().all(|p| p.applied.observed >= since)
    }
    fn history_complete(&self) -> bool {
        !self.publishers.is_empty()
            && self.head.is_none()
            && self.range.is_none()
            && self.publishers.iter().all(|publisher| {
                let state = &publisher.checkpoint.state;
                state.initialized
                    && state.walk.is_none()
                    && state.audit.is_none()
                    && state.queued.is_empty()
                    && state.gaps.is_empty()
                    && state.deferred.is_empty()
                    && !state.barrier
                    && publisher.closed.is_empty()
                    && publisher.live.is_empty()
                    && publisher.live_overflow.is_none()
                    && publisher.bridge.is_none()
                    && !publisher.restore_pending
            })
    }
}
fn range_due(s: &State, now: u64, observation_enabled: bool) -> bool {
    // Repair/explicit observation work owns its own retry clock. An unrelated
    // ordinary page failure must not consume a new goal's entire lifetime.
    s.repair
        .as_ref()
        .is_some_and(|repair| work_due(&repair.work, now))
        || (observation_enabled
            && s.observation
                .as_ref()
                .is_some_and(|goal| work_due(&goal.work, now)))
        || (s.network_retry_at <= now
            && ((!s.deferred.is_empty() && s.retry_at <= now)
                || s.walk.is_some()
                || s.audit.is_some()
                || s.queued.iter().chain(&s.gaps).any(|r| r.retry_at <= now)
                || (s.initialized
                    && (now >= s.overlap_at.saturating_add(OVERLAP)
                        || now >= s.deep_at.saturating_add(DEEP)))))
}

fn new_walk(
    floor: u64,
    upper: u64,
    now: u64,
    audit: bool,
    deep: bool,
    anchor: Option<Head>,
) -> Walk {
    Walk {
        floor,
        upper,
        until: upper,
        boundary: false,
        limit: PAGE,
        observed: now,
        audit,
        deep,
        anchor,
    }
}
fn next_range(p: &mut Publisher, index: usize, floor: u64, margin: u64, now: u64) -> Option<Query> {
    let s = &mut p.checkpoint.state;
    if !range_due(s, now, false) {
        return None;
    }
    if s.network_retry_at <= now && s.audit.is_none() && s.initialized && s.repair.is_none() {
        let deep = now >= s.deep_at.saturating_add(DEEP);
        if deep || now >= s.overlap_at.saturating_add(OVERLAP) {
            let lower = if deep {
                floor
            } else {
                floor.max(s.overlap_at.saturating_sub(margin))
            };
            // A newly scheduled delta and a simultaneously due audit share
            // one frozen walk. Older, already paginated work retains its own
            // frontier; it cannot stand in for a new audit observation.
            if let Some(w) = &mut s.walk {
                if w.until == w.upper && !w.boundary {
                    w.floor = w.floor.min(lower);
                    w.upper = w.upper.max(now.saturating_add(FUTURE_BOUND_SECONDS));
                    w.until = w.upper;
                    w.audit = true;
                    w.deep |= deep;
                    w.observed = now;
                } else {
                    s.audit = Some(new_walk(
                        lower,
                        now.saturating_add(FUTURE_BOUND_SECONDS),
                        now,
                        true,
                        deep,
                        None,
                    ));
                }
            } else {
                s.audit = Some(new_walk(
                    lower,
                    now.saturating_add(FUTURE_BOUND_SECONDS),
                    now,
                    true,
                    deep,
                    None,
                ));
            }
        }
    }
    // Ordinary classes retain their own rotation while a route-level bounded
    // burst schedules explicit observations independently of publisher state.
    const CLASSES: [usize; 5] = [0, 1, 2, 3, 4];
    for offset in 0..CLASSES.len() {
        let cursor = (p.next_class + offset) % CLASSES.len();
        let class = CLASSES[cursor];
        if class < 4 && s.network_retry_at > now {
            continue; // Preserve the ordinary work's backoff unchanged.
        }
        let query = match class {
            0 if !s.deferred.is_empty() && s.retry_at <= now => Some(Query {
                publisher: index,
                purpose: Purpose::Retry,
                since: floor,
                until: now.saturating_add(FUTURE_BOUND_SECONDS),
                limit: 16,
                observed: now,
                ids: s.deferred.iter().take(16).copied().collect(),
                epoch: 0,
                goal_episode: 0,
                work_purpose: None,
            }),
            1 => s
                .walk
                .as_ref()
                .map(|w| walk_query(w, index, Purpose::Walk, now)),
            2 => s
                .audit
                .as_ref()
                .map(|w| walk_query(w, index, Purpose::Audit, now)),
            3 if s.walk.is_none() => {
                let ranges = if s.queued.iter().any(|r| r.retry_at <= now) {
                    &mut s.queued
                } else {
                    &mut s.gaps
                };
                if let Some(i) = ranges.iter().position(|r| r.retry_at <= now) {
                    let r = ranges.remove(i);
                    s.walk = Some(new_walk(r.since, r.until, now, false, false, None));
                    s.walk
                        .as_ref()
                        .map(|w| walk_query(w, index, Purpose::Walk, now))
                } else {
                    None
                }
            }
            4 => s.repair.as_mut().and_then(|repair| {
                work_query(
                    &mut repair.work,
                    index,
                    repair.epoch,
                    Purpose::Repair,
                    floor,
                    now,
                )
            }),
            _ => None,
        };
        if query.is_some() {
            p.next_class = (cursor + 1) % CLASSES.len();
            return query;
        }
    }
    None
}
fn walk_query(w: &Walk, publisher: usize, purpose: Purpose, now: u64) -> Query {
    Query {
        publisher,
        purpose,
        since: if w.boundary { w.until } else { w.floor },
        until: w.until,
        limit: w.limit,
        observed: now,
        ids: vec![],
        epoch: 0,
        goal_episode: 0,
        work_purpose: None,
    }
}
fn release_handled(s: &mut State, handled: &BTreeSet<[u8; 32]>) {
    s.deferred.retain(|id| !handled.contains(id));
    if s.deferred.is_empty() {
        s.retry_at = 0;
    }
}
fn defer(s: &mut State, event: Head, retry: u64) {
    // One bounded date covers this publisher's exact-ID debt. A new body
    // cannot shorten an older unresolved backoff; fully discharged debt does
    // not lend its stale date to new work.
    s.retry_at = if s.deferred.is_empty() {
        retry
    } else {
        s.retry_at.max(retry)
    };
    if !s.deferred.contains(&event.id) {
        if s.deferred.len() < MAX_DEFERRED {
            s.deferred.push(event.id);
        } else {
            add_range(
                &mut s.queued,
                Range {
                    since: event.at,
                    until: event.at,
                    retry_at: retry,
                },
            );
        }
    }
}
fn new_work(floor: u64, until: u64, observed: u64) -> Box<State> {
    let mut state = State::new(floor);
    state.walk = Some(new_walk(floor, until, observed, true, true, None));
    Box::new(state)
}
fn new_goal(request: ObservationRequest, floor: u64) -> Observation {
    let work = new_work(floor, request.until, request.requested_at);
    Observation {
        request,
        epoch: 1,
        work,
        successor: None,
        explicit_finish: true,
    }
}
fn restart_goal(goal: &mut Observation, floor: u64) {
    // Applied page prefixes remain historical receipts across transport/AUTH
    // replacement. Fence the unfinished query without rewinding pagination.
    // Only a completed page set whose final prefix was lost needs a full pass.
    if work_complete(&goal.work) {
        goal.work = new_work(floor, goal.request.until, goal.request.requested_at);
        goal.explicit_finish = true;
    }
    goal.epoch = goal.epoch.saturating_add(1);
}
fn work_complete(work: &State) -> bool {
    work.initialized
        && work.walk.is_none()
        && work.audit.is_none()
        && work.gaps.is_empty()
        && work.queued.is_empty()
        && work.deferred.is_empty()
}
fn work_due(work: &State, now: u64) -> bool {
    work.network_retry_at <= now
        && (work.walk.is_some()
            || (!work.deferred.is_empty() && work.retry_at <= now)
            || work
                .queued
                .iter()
                .chain(&work.gaps)
                .any(|range| range.retry_at <= now))
}
fn work_query(
    work: &mut State,
    publisher: usize,
    epoch: u64,
    purpose: Purpose,
    floor: u64,
    now: u64,
) -> Option<Query> {
    if !work_due(work, now) {
        return None;
    }
    let mut selected = None;
    for offset in 0..2 {
        let class = (work.work_turn + offset) % 2;
        let query = if class == 0 {
            if work.deferred.is_empty() || work.retry_at > now {
                continue;
            }
            Query {
                publisher,
                purpose: Purpose::Retry,
                since: floor,
                until: now.saturating_add(FUTURE_BOUND_SECONDS),
                limit: 16,
                observed: now,
                ids: work.deferred.iter().take(16).copied().collect(),
                epoch: 0,
                goal_episode: 0,
                work_purpose: None,
            }
        } else {
            if work.walk.is_none() {
                let ranges = if work.queued.iter().any(|range| range.retry_at <= now) {
                    &mut work.queued
                } else {
                    &mut work.gaps
                };
                let Some(index) = ranges.iter().position(|range| range.retry_at <= now) else {
                    continue;
                };
                let range = ranges.remove(index);
                work.walk = Some(new_walk(range.since, range.until, now, false, false, None));
            }
            let walk = work.walk.as_mut()?;
            if purpose == Purpose::Observation && !walk.boundary {
                walk.limit = OBSERVATION_PAGE;
            }
            walk_query(walk, publisher, Purpose::Walk, now)
        };
        work.work_turn = (class + 1) % 2;
        selected = Some(query);
        break;
    }
    let mut query = selected?;
    query.work_purpose = Some(query.purpose);
    query.purpose = purpose;
    query.epoch = epoch;
    Some(query)
}
fn begin_repair(state: &mut State, floor: u64, now: u64) {
    state.barrier = true;
    let until = now.saturating_add(FUTURE_BOUND_SECONDS).max(floor);
    // A backwards clock can replace a wider scan with a smaller one. Keep
    // the uncovered history due until it has actually been read.
    if let Some(previous) = state.repair.take().filter(|old| old.until > until) {
        add_range(
            &mut state.gaps,
            Range {
                since: floor,
                until: previous.until,
                retry_at: previous.requested_at,
            },
        );
    }
    let Some(epoch) = state.repair_serial.checked_add(1) else {
        add_range(
            &mut state.gaps,
            Range {
                since: floor,
                until,
                retry_at: now,
            },
        );
        return;
    };
    state.repair_serial = epoch;
    let mut work = new_work(floor, until, now);
    work.deferred = state.deferred.clone();
    work.retry_at = state.retry_at;
    state
        .gaps
        .retain(|range| range.since < floor || range.until > until);
    state
        .queued
        .retain(|range| range.since < floor || range.until > until);
    state.repair = Some(Repair {
        epoch,
        requested_at: now,
        until,
        work,
    });
}
fn settle_work(state: &mut State, floor: u64) {
    if state
        .repair
        .as_ref()
        .is_some_and(|repair| work_complete(&repair.work))
    {
        state.repair = None;
        state.barrier = false;
    }
    if let Some(goal) = &mut state.observation {
        // A new check must wait for a paginated walk, not forever for an absent
        // exact ID. The successor inherits those IDs while its full fixed scan
        // owns the older covered ranges (also retained by ordinary history recovery).
        if goal.work.initialized && goal.work.walk.is_none() {
            if let Some(next) = goal.successor.take() {
                let owed = goal.work.deferred.clone();
                *goal = new_goal(next, floor);
                goal.work.deferred = owed;
            }
        }
    }
}
fn apply_page(
    state: &mut State,
    page: &Page,
    handled: &BTreeSet<[u8; 32]>,
    floor: u64,
    now: u64,
    retry: u64,
) {
    if page.auth {
        for event in &page.events {
            if !handled.contains(&event.id) && !page.handled.contains(&event.id) {
                defer(state, *event, retry);
            }
        }
        begin_repair(state, floor, now);
        if let Some(goal) = &mut state.observation {
            if !work_complete(&goal.work) {
                restart_goal(goal, floor);
            }
        }
        return;
    }
    if !matches!(page.query.purpose, Purpose::Repair | Purpose::Observation) {
        apply_ordinary_page(state, page, handled, floor, now, retry);
        return;
    }
    // Valid admitted bodies are still global F3 obligations, even when their
    // stale request is forbidden from advancing a newer finite witness.
    for event in &page.events {
        if !handled.contains(&event.id) && !page.handled.contains(&event.id) {
            defer(state, *event, retry);
        }
    }
    // Retiring a query invalidates its coverage witness, not the application's
    // obligation to resolve already admitted bodies from that same finite goal.
    let owed_work = if page.query.purpose == Purpose::Repair {
        state.repair.as_mut().map(|repair| &mut repair.work)
    } else {
        state
            .observation
            .as_mut()
            .filter(|goal| goal.request.episode == page.query.goal_episode)
            .map(|goal| &mut goal.work)
    };
    if let Some(work) = owed_work {
        for event in &page.events {
            if !handled.contains(&event.id) && !page.handled.contains(&event.id) {
                defer(work, *event, retry);
            }
        }
    }
    let work = if page.query.purpose == Purpose::Repair {
        state
            .repair
            .as_mut()
            .filter(|repair| repair.epoch == page.query.epoch)
            .map(|repair| (&mut repair.work, repair.requested_at, None))
    } else {
        state
            .observation
            .as_mut()
            .filter(|goal| {
                goal.epoch == page.query.epoch && goal.request.episode == page.query.goal_episode
            })
            .map(|goal| {
                (
                    &mut goal.work,
                    goal.request.requested_at,
                    Some(&mut goal.explicit_finish),
                )
            })
    };
    let Some((work, requested_at, provenance)) = work else {
        return;
    };
    for event in &page.events {
        if !handled.contains(&event.id) && !page.handled.contains(&event.id) {
            defer(work, *event, retry);
        }
    }
    if page.local_interrupt {
        return;
    }
    if page.written.is_none_or(|written| written < requested_at) {
        return;
    }
    if page.uncertain() {
        // The unchanged frozen page owns this failed span. Retain it and its
        // already handled IDs rather than creating a duplicate 15-minute gap.
        work.network_retry_at = now.saturating_add(60);
        return;
    }
    let mut ordinary = page.clone();
    ordinary.query.purpose = page.query.work_purpose.expect("work query purpose");
    apply_ordinary_page(work, &ordinary, handled, floor, now, retry);
    if ordinary.query.purpose == Purpose::Walk && work.walk.is_none() {
        if let Some(provenance) = provenance {
            *provenance &= page.finish;
        }
    }
    // Observation is discarded on reopen or replacement. Keep newly discovered
    // capped and overflow ranges available to ordinary history recovery.
    let observation_ranges = if page.query.purpose == Purpose::Observation {
        work.queued
            .iter()
            .chain(&work.gaps)
            .cloned()
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    for range in observation_ranges {
        add_range(&mut state.queued, range);
    }
}

fn apply_ordinary_page(
    s: &mut State,
    p: &Page,
    handled: &BTreeSet<[u8; 32]>,
    floor: u64,
    now: u64,
    retry: u64,
) {
    let q = &p.query;
    for e in &p.events {
        if !handled.contains(&e.id) && !p.handled.contains(&e.id) {
            defer(s, *e, retry);
        }
    }
    if p.local_interrupt {
        return;
    }
    if p.uncertain() {
        // A failed change detector does not invalidate already reconciled
        // history. Retry only the publisher suffix; scheduled audits still
        // cover older insertions. AUTH barriers retain the full query scope.
        let since = if !p.auth
            && s.initialized
            && matches!(q.purpose, Purpose::Head | Purpose::PresentHead)
        {
            s.anchor.map_or(q.since, |h| h.at.max(q.since).min(q.until))
        } else {
            q.since
        };
        add_range(
            &mut s.gaps,
            Range {
                since,
                until: q.until,
                retry_at: now.saturating_add(OVERLAP),
            },
        );
        s.barrier |= p.auth;
        s.network_retry_at = now.saturating_add(60);
        return;
    }
    if q.purpose == Purpose::Retry {
        // Missing exact IDs remain owed; empty EOSE does not mean processed.
        s.deferred
            .retain(|id| !handled.contains(id) && !p.handled.contains(id));
        // An unavailable early ID must not monopolize every retry batch.
        // Keep it owed, behind IDs that have not had this turn's opportunity.
        let attempted: Vec<_> = s
            .deferred
            .iter()
            .filter(|id| q.ids.contains(id))
            .copied()
            .collect();
        let batch_resolved = attempted.is_empty();
        s.deferred.retain(|id| !q.ids.contains(id));
        s.deferred.extend(attempted);
        if !s.deferred.is_empty() {
            // Once this batch is handled, remaining IDs have not had their
            // retry opportunity. They must not inherit this batch's backoff.
            // An unresolved attempted ID still retains the existing delay.
            s.retry_at = s.retry_at.max(if batch_resolved {
                now.saturating_add(1)
            } else {
                retry.max(now.saturating_add(if p.events.is_empty() { 60 } else { 1 }))
            });
        }
        return;
    }
    if matches!(q.purpose, Purpose::Head | Purpose::PresentHead) {
        let newest = p
            .events
            .iter()
            .filter(|e| e.at <= q.observed)
            .max_by_key(|e| (e.at, std::cmp::Reverse(e.id)))
            .copied();
        let future = p.events.iter().any(|e| e.at > q.observed);
        if future {
            // Future bodies are applied, but never become the ordinary anchor.
            if let Some(e) = p.events.first() {
                if s.future != Some(*e) {
                    add_range(
                        &mut s.queued,
                        Range {
                            since: e.at,
                            until: e.at,
                            retry_at: now,
                        },
                    );
                    s.future = Some(*e);
                }
            }
            return;
        }
        if !s.initialized || newest != s.anchor {
            let lower = if s.initialized {
                s.anchor.map_or(floor, |h| h.at)
            } else {
                floor
            };
            if newest.is_some_and(|h| h.at >= lower) || !s.initialized {
                let mut w = new_walk(lower, q.observed, q.observed, false, false, newest);
                if !s.initialized {
                    w.audit = true;
                    w.deep = true;
                }
                if newest.is_none() && p.finish {
                    s.initialized = true;
                    s.frontier = s.frontier.max(q.observed);
                    s.overlap_at = q.observed;
                    s.deep_at = q.observed;
                } else if s.walk.is_none() {
                    s.walk = Some(w);
                } else if let Some(active) = &s.walk {
                    if active.upper < w.upper {
                        add_range(
                            &mut s.queued,
                            Range {
                                since: lower,
                                until: w.upper,
                                retry_at: now,
                            },
                        );
                    }
                }
            }
        }
        s.observed = now;
        return;
    }
    let audit = q.purpose == Purpose::Audit;
    let Some(w) = (if audit { &s.audit } else { &s.walk }).as_ref() else {
        return;
    };
    // A later head cannot change the frozen query being acknowledged.
    if walk_query(w, q.publisher, q.purpose, now).since != q.since || w.until != q.until {
        return;
    }
    let boundary = w.boundary;
    let count = p.events.len() as u32;
    if !boundary {
        s.cap = s.cap.max(count);
    }
    let oldest = p.events.iter().map(|e| e.at).min();
    if (p.finish && !p.more && !boundary) || oldest.is_none() {
        finish_walk(s, audit);
    } else if boundary {
        let ambiguous =
            p.more || (!p.finish && (count >= q.limit || (count > 0 && count >= s.cap)));
        if ambiguous && q.limit < MAX_PAGE {
            let w = if audit {
                s.audit.as_mut()
            } else {
                s.walk.as_mut()
            }
            .unwrap();
            w.limit = (q.limit * 2).min(MAX_PAGE);
        } else {
            if ambiguous {
                add_range(
                    &mut s.gaps,
                    Range {
                        since: q.since,
                        until: q.until,
                        retry_at: now.saturating_add(OVERLAP),
                    },
                );
            }
            let w = if audit {
                s.audit.as_mut()
            } else {
                s.walk.as_mut()
            }
            .unwrap();
            if w.until == w.floor {
                finish_walk(s, audit);
            } else {
                w.until -= 1;
                w.boundary = false;
                w.limit = PAGE;
            }
        }
    } else {
        let w = if audit {
            s.audit.as_mut()
        } else {
            s.walk.as_mut()
        }
        .unwrap();
        w.until = oldest.expect("nonempty");
        w.boundary = true;
        w.limit = PAGE;
    }
}
fn finish_walk(s: &mut State, audit: bool) {
    let w = if audit { s.audit.take() } else { s.walk.take() }.expect("active walk");
    s.frontier = s.frontier.max(w.upper.min(w.observed));
    s.initialized = true;
    if let Some(h) = w.anchor {
        if s.anchor.is_none_or(|old| h.at >= old.at) {
            s.anchor = Some(h);
        }
    }
    if w.audit {
        s.overlap_at = s.overlap_at.max(w.observed);
    }
    if w.deep {
        s.deep_at = s.deep_at.max(w.observed);
    }
    // A barrier is cleared only by a completed full audit with no unresolved
    // gaps or application retries. Head equality can never clear it.
    if w.deep && s.repair.is_none() && s.gaps.is_empty() && s.deferred.is_empty() {
        s.barrier = false;
    }
}

#[cfg(test)]
#[path = "incremental_recovery_tests.rs"]
mod tests;
