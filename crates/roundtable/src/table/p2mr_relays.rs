//! A Post-quantum table's state checkpoints on its Nostr relays
//! (`docs/post-quantum-multisig.md` §4, `docs/p2mr-multisig-spec.md` §5).
//!
//! # The exchange is Tally's
//!
//! A member's checkpoint for one device id lives at one slot,
//! [`crate::table::p2mr_state::checkpoint_address`]. Each sealed checkpoint travels as one
//! Nostr event signed by the member's table publisher, with the single tag `["c", slot]` and
//! the sealed bytes, in lowercase hex, as its content. As for Tally's checkpoints
//! (`docs/tally.md`, `crate::envelope::tally`):
//!
//! - **Read**: each relay of the table's list is asked for the newest event with that author
//!   and `#c` value (`limit: 1`), and every relay must answer to the end of its stored page.
//! - **Publish**: the event goes to every relay, and every relay must accept it.
//! - **Readback**: every relay must then return exactly that event as the newest.
//!
//! The event time binds the sealed sequence as Tally binds its checkpoint's timestamp: the
//! journal keeps each checkpoint's exact sealed bytes and event time, a successor's event time
//! is strictly later than its predecessor's, and a reader accepts an authenticated checkpoint
//! only if the journal holds its sequence at that digest and that event time. A retry
//! publishes the journaled event again, never a new one for the same sequence.
//!
//! There is no quorum and no timeout shrinks the set. Anything else within the round's bound
//! — a relay that does not connect, answer, accept or return the event, an authentication it
//! cannot complete, a malformed answer, or the deadline — fails the round, and the approval
//! signs statelessly.
//!
//! The events use their own kind, [`P2MR_CHECKPOINT_KIND`], so a table's ordinary courier
//! subscription (kind [`crate::ROUNDTABLE_KIND`]) never carries them.

use std::time::Duration;

use bitcoin::secp256k1::XOnlyPublicKey;

use crate::addressing::{Addressing, Filter, RelayRequirements, RelayVisibility};
use crate::elapsed::Deadline as NativeDeadline;
use crate::socket::auth::build_auth_event_for_job;
use crate::socket::event::{self, Minted, Window};
use crate::socket::grammar::{self, RelayMessage, SubscriptionId};
use crate::socket::hub::{AuthRequest, Authority, WriteClass, WritePermit};
use crate::socket::seams::{Deadline, Entropy, LinkStep, RelayLink, RequestPurpose, StreamSigner};
use crate::table::p2mr_state::Held;

/// The Nostr kind of a Post-quantum state checkpoint event: a regular event, kept apart from
/// the table's ordinary messages.
pub const P2MR_CHECKPOINT_KIND: u16 = 9390;

/// How long one round may take, from its first request to its last readback.
pub(crate) const ROUND_TIMEOUT: Duration = Duration::from_secs(20);

/// The most items one round takes from one relay in one step.
const DRAIN_PER_ROUTE: usize = 16;
/// The most messages one relay may send in one round.
const MAX_MESSAGES_PER_ROUTE: u32 = 64;
/// The most authentication challenges one relay may pose in one round.
const MAX_AUTH_ROUNDS: u8 = 2;

/// One member's checkpoint slot as an addressing class: one author, one exact `c` tag.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckpointSlot {
    publisher: XOnlyPublicKey,
    slot: [u8; 32],
}

impl CheckpointSlot {
    /// The slot `slot` of the member whose table publisher is `publisher`.
    pub(crate) fn new(publisher: XOnlyPublicKey, slot: [u8; 32]) -> Self {
        Self { publisher, slot }
    }

    /// The newest event at the slot (NIP-01 `limit: 1`).
    fn newest_filter(&self) -> Filter {
        Filter::by_author(self.publisher)
            .kind(P2MR_CHECKPOINT_KIND)
            .checkpoint(self.slot)
            .limit(1)
    }

    /// The signed event carrying one sealed checkpoint.
    pub(crate) fn event(
        &self,
        signer: &(impl StreamSigner + ?Sized),
        held: &Held,
    ) -> Option<Minted> {
        if signer.public() != self.publisher {
            return None;
        }
        let minted = event::mint(
            signer,
            P2MR_CHECKPOINT_KIND,
            &self.event_tags(),
            &event::lower_hex(&held.sealed),
            held.created_at,
        )
        .ok()?;
        (minted.event.len() <= event::MAX_EVENT_BYTES).then_some(minted)
    }

    /// The sealed checkpoint an event at this slot carries, if the event is this member's,
    /// well formed and correctly signed.
    fn open(&self, raw: &[u8], window: Window) -> Option<Held> {
        let admitted = event::admit(raw, self, window).ok()?;
        Some(Held {
            sealed: decode_hex(&admitted.content)?,
            created_at: admitted.created_at,
        })
    }
}

impl Addressing for CheckpointSlot {
    fn event_kind(&self) -> u16 {
        P2MR_CHECKPOINT_KIND
    }
    fn event_tags(&self) -> String {
        format!("[[\"c\",\"{}\"]]", event::lower_hex(&self.slot))
    }
    fn read_identity(&self) -> XOnlyPublicKey {
        self.publisher
    }
    fn standing_filter(&self, cursor: u64, margin: u64) -> Filter {
        self.newest_filter().since(cursor.saturating_sub(margin))
    }
    fn relay_visibility(&self, _members: usize) -> RelayVisibility {
        RelayVisibility {
            keys_seen: 1,
            reveals_membership: false,
            wraps_per_message: 1,
        }
    }
    fn admits(&self, author: &XOnlyPublicKey) -> bool {
        *author == self.publisher
    }
    fn relay_requirements(&self) -> RelayRequirements {
        RelayRequirements {
            must_serve_by_author: true,
        }
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let text = text.as_bytes();
    if text.len() % 2 != 0 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    text.chunks_exact(2)
        .map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?))
        .collect()
}

/// The round failed: sign statelessly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RoundFailed;

/// Where a round stands after a step.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum RoundProgress {
    /// Still waiting on some relay.
    Waiting,
    /// Every relay answered the read: each one's newest checkpoint, in relay order. The
    /// caller publishes next, or drops the round.
    Read(Vec<Option<Held>>),
    /// Every relay accepted the published event and answered the readback: each one's
    /// newest checkpoint, in relay order.
    Confirmed(Vec<Option<Held>>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Reading,
    Read,
    Publishing,
    Readback,
    Confirmed,
    Failed,
}

struct Route<L> {
    link: L,
    url: String,
    request: Option<SubscriptionId>,
    newest: Option<Held>,
    events: u8,
    done: bool,
    messages: u32,
    /// A challenge waiting for its proof, and the proof's event id once sent.
    challenge: Option<String>,
    proof: Option<[u8; 32]>,
    awaiting_auth: bool,
    auth_rounds: u8,
    permit: Option<WritePermit>,
    acknowledged: bool,
}

/// One read, or one read-publish-readback, of a member's checkpoint slot on every relay of
/// the table's list, advanced one bounded, non-blocking step at a time.
pub(crate) struct Round<L> {
    routes: Vec<Route<L>>,
    phase: Phase,
    slot: CheckpointSlot,
    window: Window,
    expires: NativeDeadline,
    carrier: Authority,
    attempt: [u8; 32],
    event: Option<Minted>,
}

impl<L> Drop for Round<L> {
    fn drop(&mut self) {
        self.carrier.revoke();
    }
}

impl<L: RelayLink> Round<L> {
    /// Ask every relay, `links` in the order of the table's list with their URLs, for the
    /// newest checkpoint at `slot`.
    pub(crate) fn begin(
        links: Vec<(L, String)>,
        slot: CheckpointSlot,
        window: Window,
        timeout: Duration,
        entropy: &mut impl Entropy,
    ) -> Result<Self, RoundFailed> {
        if links.is_empty() {
            return Err(RoundFailed);
        }
        let expires = NativeDeadline::after(timeout).map_err(|_| RoundFailed)?;
        let mut attempt = [0; 32];
        entropy.fill(&mut attempt).ok_or(RoundFailed)?;
        let mut routes = Vec::with_capacity(links.len());
        for (mut link, url) in links {
            link.set_identity(slot.publisher.serialize())
                .map_err(|_| RoundFailed)?;
            routes.push(Route {
                link,
                url,
                request: None,
                newest: None,
                events: 0,
                done: false,
                messages: 0,
                challenge: None,
                proof: None,
                awaiting_auth: false,
                auth_rounds: 0,
                permit: None,
                acknowledged: false,
            });
        }
        let mut round = Self {
            routes,
            phase: Phase::Reading,
            slot,
            window,
            expires,
            carrier: Authority::adopted_until(Some(expires)),
            attempt,
            event: None,
        };
        for i in 0..round.routes.len() {
            round.request(i, entropy)?;
        }
        Ok(round)
    }

    fn fail<T>(&mut self) -> Result<T, RoundFailed> {
        self.phase = Phase::Failed;
        self.carrier.revoke();
        Err(RoundFailed)
    }

    fn deadline(&self) -> Deadline {
        Deadline::from_bound(self.expires)
    }

    fn request(&mut self, i: usize, entropy: &mut impl Entropy) -> Result<(), RoundFailed> {
        let mut random = [0; 16];
        entropy.fill(&mut random).ok_or(RoundFailed)?;
        let id = SubscriptionId::from_random(random);
        let bytes = grammar::build_req(id, &self.slot.newest_filter().to_string());
        let deadline = self.deadline();
        let route = &mut self.routes[i];
        route
            .link
            .request(&bytes, RequestPurpose::Interactive, deadline)
            .map_err(|_| RoundFailed)?;
        route.request = Some(id);
        route.newest = None;
        route.events = 0;
        route.done = false;
        Ok(())
    }

    fn close_request(&mut self, i: usize) -> Result<(), RoundFailed> {
        let deadline = self.deadline();
        let route = &mut self.routes[i];
        if let Some(id) = route.request.take() {
            route
                .link
                .send(&grammar::build_close(id), deadline)
                .map_err(|_| RoundFailed)?;
        }
        Ok(())
    }

    /// Hand the event to every relay that has not taken it yet.
    fn offer(&mut self) -> Result<(), RoundFailed> {
        let Some(event) = self.event.clone() else {
            return Err(RoundFailed);
        };
        let deadline = self.deadline();
        for route in &mut self.routes {
            if route.permit.is_some() {
                continue;
            }
            // A shared writer may be busy: this route is offered again next step.
            let Some(permit) = route.link.offer_write_permit(
                event.id,
                self.attempt,
                self.carrier.clone(),
                WriteClass::DurableOriginal,
                self.expires,
            ) else {
                continue;
            };
            if !permit.arm() {
                return Err(RoundFailed);
            }
            route.permit = Some(permit.clone());
            route
                .link
                .publish_authorized(&event.event, permit, deadline)
                .map_err(|_| RoundFailed)?;
        }
        Ok(())
    }

    /// Publish `event` to every relay, after the read; then read it back.
    pub(crate) fn publish(&mut self, event: Minted) -> Result<(), RoundFailed> {
        if self.phase != Phase::Read {
            return self.fail();
        }
        self.event = Some(event);
        self.phase = Phase::Publishing;
        if self.offer().is_err() {
            return self.fail();
        }
        Ok(())
    }

    /// One bounded, non-blocking step over every relay.
    pub(crate) fn step(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<RoundProgress, RoundFailed> {
        if matches!(self.phase, Phase::Failed) || self.expires.remaining().is_err() {
            return self.fail();
        }
        match self.advance(signer, now, entropy) {
            Ok(progress) => Ok(progress),
            Err(RoundFailed) => self.fail(),
        }
    }

    fn advance(
        &mut self,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<RoundProgress, RoundFailed> {
        if matches!(self.phase, Phase::Read | Phase::Confirmed) {
            // Waiting on the caller, or finished: nothing more is read.
            return Ok(RoundProgress::Waiting);
        }
        for i in 0..self.routes.len() {
            for _ in 0..DRAIN_PER_ROUTE {
                let poll = self.expires.intersect(
                    NativeDeadline::after(Duration::from_millis(1))
                        .unwrap_or_else(|_| NativeDeadline::expired()),
                );
                let item = self.routes[i]
                    .link
                    .step(Deadline::from_bound(poll))
                    .map_err(|_| RoundFailed)?;
                match item {
                    LinkStep::Message(bytes) => self.message(i, &bytes, signer, now, entropy)?,
                    LinkStep::CreditedMessage(envelope) => {
                        let result = self.message(i, envelope.as_bytes(), signer, now, entropy);
                        let credit = envelope.into_credit();
                        match result {
                            Ok(()) => credit.committed(),
                            Err(error) => {
                                credit.retire_incomplete();
                                return Err(error);
                            }
                        }
                    }
                    LinkStep::Lagged => return Err(RoundFailed),
                    LinkStep::Retired(id) if self.routes[i].request == Some(id) => {
                        // The scheduler retired the read: ask again, within the same bound.
                        self.close_request(i)?;
                        self.request(i, entropy)?;
                    }
                    LinkStep::Written(..) | LinkStep::Retired(_) => {}
                    LinkStep::Quiet => break,
                }
                if self.routes[i].challenge.is_some() {
                    self.authenticate(i, signer, now, entropy)?;
                }
            }
        }
        match self.phase {
            Phase::Reading if self.routes.iter().all(|r| r.done) => {
                self.phase = Phase::Read;
                Ok(RoundProgress::Read(self.newest()))
            }
            Phase::Publishing => {
                if self.routes.iter().any(|r| r.permit.is_none()) {
                    self.offer()?;
                }
                if self.routes.iter().all(|r| r.acknowledged) {
                    self.phase = Phase::Readback;
                    for i in 0..self.routes.len() {
                        self.request(i, entropy)?;
                    }
                }
                Ok(RoundProgress::Waiting)
            }
            Phase::Readback if self.routes.iter().all(|r| r.done) => {
                self.phase = Phase::Confirmed;
                Ok(RoundProgress::Confirmed(self.newest()))
            }
            _ => Ok(RoundProgress::Waiting),
        }
    }

    fn newest(&self) -> Vec<Option<Held>> {
        self.routes.iter().map(|r| r.newest.clone()).collect()
    }

    fn message(
        &mut self,
        i: usize,
        raw: &[u8],
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<(), RoundFailed> {
        let route = &mut self.routes[i];
        route.messages += 1;
        if route.messages > MAX_MESSAGES_PER_ROUTE {
            return Err(RoundFailed);
        }
        let message = grammar::parse(raw).map_err(|_| RoundFailed)?;
        let reading = matches!(self.phase, Phase::Reading | Phase::Readback);
        match message {
            RelayMessage::Auth(challenge) => {
                // As Tally: a relay may ask for authentication before it serves a read, never
                // in the middle of a publication.
                if !reading {
                    return Err(RoundFailed);
                }
                self.close_request(i)?;
                let route = &mut self.routes[i];
                route.auth_rounds += 1;
                if route.auth_rounds > MAX_AUTH_ROUNDS {
                    return Err(RoundFailed);
                }
                route.done = false;
                route.newest = None;
                route.awaiting_auth = true;
                route.challenge = Some(challenge);
                route.proof = None;
                self.authenticate(i, signer, now, entropy)?;
            }
            RelayMessage::Event {
                subscription,
                event,
            } if route.request == Some(subscription) => {
                if route.done || route.awaiting_auth || route.events > 0 {
                    // `limit: 1` asks for one event; a second is not this relay's answer.
                    return Err(RoundFailed);
                }
                let held = self.slot.open(&event, self.window).ok_or(RoundFailed)?;
                let route = &mut self.routes[i];
                route.newest = Some(held);
                route.events += 1;
            }
            RelayMessage::Eose(end) if route.request == Some(end.subscription) => {
                if route.done || route.awaiting_auth || end.auth || (end.more && route.events == 0)
                {
                    return Err(RoundFailed);
                }
                self.close_request(i)?;
                self.routes[i].done = true;
            }
            RelayMessage::ClosedAuthRequired(id) if route.request == Some(id) => {
                route.link.authentication_required();
                route.request = None;
                route.awaiting_auth = true;
                route.done = false;
                route.newest = None;
            }
            RelayMessage::Closed(id) if route.request == Some(id) => return Err(RoundFailed),
            RelayMessage::Ok {
                event_id, accepted, ..
            } => {
                if route.proof == Some(event_id) {
                    if !accepted {
                        return Err(RoundFailed);
                    }
                    route.proof = None;
                    route.awaiting_auth = false;
                    self.request(i, entropy)?;
                } else if self.phase == Phase::Publishing
                    && self.event.as_ref().is_some_and(|e| e.id == event_id)
                {
                    if !accepted {
                        return Err(RoundFailed);
                    }
                    route.acknowledged = true;
                }
            }
            // A notice, an answer about another event, or another reader's frame.
            _ => {}
        }
        Ok(())
    }

    fn authenticate(
        &mut self,
        i: usize,
        signer: &(impl StreamSigner + ?Sized),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<(), RoundFailed> {
        let Some(challenge) = self.routes[i].challenge.clone() else {
            return Ok(());
        };
        let request = match self.routes[i]
            .link
            .authentication_request(&challenge)
            .map_err(|_| RoundFailed)?
        {
            AuthRequest::NeedsEntropy => {
                let mut job = [0; 16];
                entropy.fill(&mut job).ok_or(RoundFailed)?;
                AuthRequest::Proof(job)
            }
            request => request,
        };
        match request {
            AuthRequest::Accepted => {
                let route = &mut self.routes[i];
                route.challenge = None;
                route.awaiting_auth = false;
                self.request(i, entropy)?;
            }
            // Another owner is proving this identity on the shared connection: ask again.
            AuthRequest::Pending => {}
            AuthRequest::Refused | AuthRequest::NeedsEntropy => return Err(RoundFailed),
            AuthRequest::Proof(job) => {
                let deadline = self.deadline();
                let route = &mut self.routes[i];
                let proof = build_auth_event_for_job(signer, &route.url, &challenge, now, job)
                    .map_err(|_| RoundFailed)?;
                route
                    .link
                    .send(&grammar::build_auth(&proof.event), deadline)
                    .map_err(|_| RoundFailed)?;
                route.challenge = None;
                route.proof = Some(proof.id);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::seams::{LinkError, StreamSigner};
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct Signer(Keypair);
    impl StreamSigner for Signer {
        fn public(&self) -> XOnlyPublicKey {
            self.0.x_only_public_key().0
        }
        fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
            Some(
                Secp256k1::new()
                    .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.0)
                    .serialize(),
            )
        }
    }

    fn signer() -> Signer {
        Signer(Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[7; 32]).unwrap(),
        ))
    }

    struct Entropy;
    impl crate::socket::seams::Entropy for Entropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            bytes.fill(3);
            Some(())
        }
    }

    /// One relay's stored events, shared by every link to it.
    #[derive(Default)]
    struct Store {
        events: Vec<serde_json::Value>,
        refuse: bool,
        deaf: bool,
    }

    struct Link {
        store: Arc<Mutex<Store>>,
        incoming: VecDeque<Vec<u8>>,
    }

    impl RelayLink for Link {
        fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
            let v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let store = self.store.lock().unwrap();
            if store.deaf {
                return Ok(());
            }
            match v[0].as_str().unwrap() {
                "REQ" => {
                    let filter = &v[2];
                    let slot = filter["#c"][0].as_str().unwrap();
                    let newest = store
                        .events
                        .iter()
                        .filter(|e| e["tags"][0][1] == slot && e["kind"] == filter["kinds"][0])
                        .max_by_key(|e| e["created_at"].as_u64().unwrap());
                    if let Some(event) = newest {
                        self.incoming.push_back(
                            serde_json::to_vec(&serde_json::json!(["EVENT", v[1], event])).unwrap(),
                        );
                    }
                    self.incoming
                        .push_back(serde_json::to_vec(&serde_json::json!(["EOSE", v[1]])).unwrap());
                }
                "EVENT" => {
                    let id = v[1]["id"].as_str().unwrap().to_owned();
                    let accepted = !store.refuse;
                    drop(store);
                    if accepted {
                        self.store.lock().unwrap().events.push(v[1].clone());
                    }
                    self.incoming.push_back(
                        serde_json::to_vec(&serde_json::json!(["OK", id, accepted, ""])).unwrap(),
                    );
                }
                _ => {}
            }
            Ok(())
        }
        fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
            Ok(self
                .incoming
                .pop_front()
                .map_or(LinkStep::Quiet, LinkStep::Message))
        }
    }

    fn links(relays: &[Arc<Mutex<Store>>]) -> Vec<(Link, String)> {
        relays
            .iter()
            .enumerate()
            .map(|(i, store)| {
                (
                    Link {
                        store: store.clone(),
                        incoming: VecDeque::new(),
                    },
                    format!("wss://relay{i}.example"),
                )
            })
            .collect()
    }

    fn window() -> Window {
        Window {
            table_created: 1_000,
            backdate_margin: 7_200,
            now: 5_000,
        }
    }

    fn drive(round: &mut Round<Link>, signer: &Signer) -> Result<RoundProgress, RoundFailed> {
        for _ in 0..8 {
            match round.step(signer, 5_000, &mut Entropy)? {
                RoundProgress::Waiting => continue,
                done => return Ok(done),
            }
        }
        Ok(RoundProgress::Waiting)
    }

    #[test]
    fn a_round_reads_publishes_and_reads_back_on_every_relay() {
        let signer = signer();
        let slot = CheckpointSlot::new(signer.public(), [9; 32]);
        let relays = [Arc::default(), Arc::default()];
        let mut round =
            Round::begin(links(&relays), slot, window(), ROUND_TIMEOUT, &mut Entropy).unwrap();
        assert_eq!(
            drive(&mut round, &signer),
            Ok(RoundProgress::Read(vec![None, None]))
        );
        let held = Held {
            sealed: vec![1, 2, 3],
            created_at: 4_000,
        };
        round.publish(slot.event(&signer, &held).unwrap()).unwrap();
        assert_eq!(
            drive(&mut round, &signer),
            Ok(RoundProgress::Confirmed(vec![
                Some(held.clone()),
                Some(held.clone())
            ]))
        );
        // A later read sees the newest, by event time.
        let older = Held {
            sealed: vec![4],
            created_at: 3_000,
        };
        relays[1]
            .lock()
            .unwrap()
            .events
            .push(serde_json::from_slice(&slot.event(&signer, &older).unwrap().event).unwrap());
        let mut again =
            Round::begin(links(&relays), slot, window(), ROUND_TIMEOUT, &mut Entropy).unwrap();
        assert_eq!(
            drive(&mut again, &signer),
            Ok(RoundProgress::Read(vec![Some(held.clone()), Some(held)]))
        );
    }

    #[test]
    fn a_refusing_relay_fails_the_round_and_a_silent_one_never_completes_it() {
        let signer = signer();
        let slot = CheckpointSlot::new(signer.public(), [9; 32]);
        let refusing: Arc<Mutex<Store>> = Arc::default();
        refusing.lock().unwrap().refuse = true;
        let mut round = Round::begin(
            links(&[Arc::default(), refusing]),
            slot,
            window(),
            ROUND_TIMEOUT,
            &mut Entropy,
        )
        .unwrap();
        assert!(matches!(
            drive(&mut round, &signer),
            Ok(RoundProgress::Read(_))
        ));
        let held = Held {
            sealed: vec![1],
            created_at: 4_000,
        };
        round.publish(slot.event(&signer, &held).unwrap()).unwrap();
        assert_eq!(drive(&mut round, &signer), Err(RoundFailed));

        let deaf: Arc<Mutex<Store>> = Arc::default();
        deaf.lock().unwrap().deaf = true;
        let mut round = Round::begin(
            links(&[Arc::default(), deaf]),
            slot,
            window(),
            Duration::from_millis(50),
            &mut Entropy,
        )
        .unwrap();
        assert_eq!(drive(&mut round, &signer), Ok(RoundProgress::Waiting));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(drive(&mut round, &signer), Err(RoundFailed));
    }

    #[test]
    fn an_event_from_another_author_or_slot_fails_the_read() {
        let signer = signer();
        let slot = CheckpointSlot::new(signer.public(), [9; 32]);
        let relay: Arc<Mutex<Store>> = Arc::default();
        // Another key's event under this slot's tag.
        let other = Signer(Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[8; 32]).unwrap(),
        ));
        let foreign = CheckpointSlot::new(other.public(), [9; 32])
            .event(
                &other,
                &Held {
                    sealed: vec![5],
                    created_at: 4_000,
                },
            )
            .unwrap();
        relay
            .lock()
            .unwrap()
            .events
            .push(serde_json::from_slice(&foreign.event).unwrap());
        let mut round =
            Round::begin(links(&[relay]), slot, window(), ROUND_TIMEOUT, &mut Entropy).unwrap();
        assert_eq!(drive(&mut round, &signer), Err(RoundFailed));
        assert!(slot
            .event(
                &other,
                &Held {
                    sealed: vec![],
                    created_at: 1
                }
            )
            .is_none());
    }
}
