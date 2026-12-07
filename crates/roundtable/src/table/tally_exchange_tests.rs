use super::*;
use crate::{
    crypto::stream::{Plane, PublisherKey},
    motion::tally_checkpoint::Delta,
    socket::{event, seams::ControlWrite},
    table::{member::OsEntropy, seams::StoreLayout},
};
use bitcoin::{
    hex::FromHex,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
};
struct Signer(SecretKey);
impl StreamSigner for Signer {
    fn public(&self) -> XOnlyPublicKey {
        self.0.x_only_public_key(&Secp256k1::new()).0
    }
    fn sign(&self, digest: &Id) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(
                    &Message::from_digest(*digest),
                    &Keypair::from_secret_key(&Secp256k1::new(), &self.0),
                )
                .serialize(),
        )
    }
}
fn secret(n: u32) -> SecretKey {
    let mut b = [0; 32];
    b[28..].copy_from_slice(&n.to_be_bytes());
    SecretKey::from_slice(&b).unwrap()
}
struct Random(u8);
impl Entropy for Random {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0 = self.0.wrapping_add(1);
        bytes.fill(self.0);
        Some(())
    }
}
struct Fixture {
    policy: Policy,
    state: Checkpoint,
    stream: StreamKey,
    member: Signer,
    publisher: PublisherKey,
}
impl Fixture {
    fn new() -> Self {
        let f: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json"))
                .unwrap();
        let raw = |name| Vec::<u8>::from_hex(f["profiles"][0][name].as_str().unwrap()).unwrap();
        let policy = Policy::decode(&raw("policy_bytes")).unwrap();
        let mut state = Checkpoint::decode(&raw("checkpoint_bytes")).unwrap();
        state.windows[0].unavailable = 0;
        state.delta.clear();
        state.context = [0; 32];
        state.plan = [0; 32];
        let stream = StreamKey::derive(Plane::Table, &[52; 32], &policy.wallet).unwrap();
        let publisher = PublisherKey::derive(&secret(2001), &[73; 32], &policy.wallet).unwrap();
        Self {
            policy,
            state,
            stream,
            member: Signer(secret(1001)),
            publisher,
        }
    }
    fn original(&self, state: &Checkpoint, entropy: u8) -> Original {
        let minted = tally::build_original(
            &self.stream,
            &self.policy,
            1,
            &self.member,
            &self.publisher,
            state,
            &mut Random(entropy),
        )
        .unwrap();
        tally::open_original(
            &minted.event,
            &self.stream,
            &self.policy,
            1,
            self.publisher.public(),
            event::Window {
                table_created: 1,
                backdate_margin: 0,
                now: u64::from(state.timestamp),
            },
        )
        .unwrap()
    }
    fn scope(&self) -> (Id, Id) {
        (self.policy.id().unwrap(), self.state.owner)
    }
}
fn successor(previous: &Checkpoint, mask: u32) -> Checkpoint {
    let mut c = previous.clone();
    c.sequence += 1;
    c.timestamp += 1;
    c.previous = previous.digest().unwrap();
    c.attempt[0] = c.attempt[0].wrapping_add(1);
    c.windows[0].unavailable = mask;
    c.delta = if mask == 0 {
        vec![]
    } else {
        vec![Delta {
            header: c.windows[0].header,
            mask,
        }]
    };
    c.context = if mask == 0 { [0; 32] } else { [11; 32] };
    c.plan = c.context;
    c
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tally-exchange-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn layout(&self) -> StoreLayout {
        StoreLayout::beside(&self.0, "member")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
#[derive(Clone, Copy, Default)]
enum Fault {
    #[default]
    None,
    NoAck,
    NoReadback,
    OldReadback,
    Duplicate,
    NoEose,
    BeforeFlush,
    LateFlush,
    PendingWithoutFlush,
    NotAdmitted,
    RetireOnce,
    AlwaysRetire,
    Auth,
    AuthRefused,
    AuthHidden,
    More,
    NoAuthority,
    HoldWrite,
    /// The relay's socket closes as the request's write notice is taken.
    RevokeOnWritten,
}
/// The socket and the host behind it, kept apart as the shared hub keeps them.
struct Liveness {
    socket: Authority,
    host: Authority,
}
impl ObservationAuthority for Liveness {
    fn is_current(&self) -> bool {
        self.socket.is_current() && self.host.is_current()
    }
    fn host_current(&self) -> bool {
        self.host.is_current()
    }
}
struct Link {
    class: evidence::EvidenceClass,
    evidence: Vec<(ControlWrite, evidence::SendTicket)>,
    url: String,
    /// This relay's socket. Revoking it is a closed or broken connection.
    authority: Authority,
    /// The host's network and sleep signal for this connection.
    host: Authority,
    incoming: VecDeque<LinkStep>,
    old: Option<Vec<u8>>,
    published: Option<Vec<u8>>,
    published_original: Option<Vec<u8>>,
    sent: Arc<Mutex<Vec<Value>>>,
    fault: Fault,
    requests: usize,
    publication_ready: AtomicBool,
    publication_offers: AtomicUsize,
}
impl Link {
    fn new(url: &str, old: Option<Vec<u8>>, fault: Fault) -> Self {
        Self {
            class: evidence::EvidenceClass::LocalFlushed,
            evidence: vec![],
            url: url.into(),
            authority: Authority::adopted(),
            host: Authority::adopted(),
            incoming: VecDeque::new(),
            old,
            published: None,
            published_original: None,
            sent: Arc::new(Mutex::new(vec![])),
            fault,
            requests: 0,
            publication_ready: AtomicBool::new(true),
            publication_offers: AtomicUsize::new(0),
        }
    }
    fn push(&mut self, message: Value) {
        self.incoming
            .push_back(LinkStep::Message(serde_json::to_vec(&message).unwrap()));
    }
}
impl RelayLink for Link {
    fn evidence_class(&self) -> evidence::EvidenceClass {
        self.class
    }
    fn request_tracked(
        &mut self,
        raw: &[u8],
        purpose: RequestPurpose,
        deadline: Deadline,
        ticket: evidence::SendTicket,
    ) -> Result<(), LinkError> {
        crate::socket::seams::validate_tracked_send(raw, Some(purpose), &ticket)?;
        if !matches!(self.fault, Fault::NotAdmitted) {
            ticket.start().map_err(|_| LinkError::Canceled)?;
        }
        let v: Value = serde_json::from_slice(raw).unwrap();
        let id = SubscriptionId::from_wire(v[1].as_str().unwrap().as_bytes()).unwrap();
        self.evidence.push((ControlWrite::Request(id), ticket));
        self.request(raw, purpose, deadline)
    }
    fn authentication_tracked(
        &mut self,
        raw: &[u8],
        deadline: Deadline,
        ticket: evidence::SendTicket,
    ) -> Result<(), LinkError> {
        crate::socket::seams::validate_tracked_send(raw, None, &ticket)?;
        ticket.start().map_err(|_| LinkError::Canceled)?;
        let v: Value = serde_json::from_slice(raw).unwrap();
        let id = Vec::<u8>::from_hex(v[1]["id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        self.evidence
            .push((ControlWrite::Authentication(id), ticket));
        self.send(raw, deadline)
    }
    fn request(
        &mut self,
        raw: &[u8],
        purpose: RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        // Single-slot bootstrap and live signing evidence must use bounded
        // interactive service, not queue as a broad background history walk.
        assert_eq!(purpose, RequestPurpose::Interactive);
        self.send(raw, deadline)
    }
    fn authentication_url(&self) -> Option<&str> {
        Some(&self.url)
    }
    fn observation_authority(&self) -> Option<Arc<dyn ObservationAuthority>> {
        if matches!(self.fault, Fault::NoAuthority) {
            None
        } else {
            Some(Arc::new(Liveness {
                socket: self.authority.clone(),
                host: self.host.clone(),
            }))
        }
    }
    fn offer_write_permit(
        &self,
        event: Id,
        identity: Id,
        carrier: Authority,
        class: WriteClass,
        expires: crate::elapsed::Deadline,
    ) -> Option<WritePermit> {
        self.publication_offers.fetch_add(1, Ordering::Relaxed);
        self.publication_ready.load(Ordering::Acquire).then(|| {
            WritePermit::offer(
                self.authority.clone(),
                carrier,
                identity,
                event,
                class,
                expires,
            )
        })
    }
    fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: WritePermit,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        assert!(permit.submit());
        if matches!(self.fault, Fault::HoldWrite) {
            return Ok(());
        }
        if !permit.start() {
            return Err(LinkError::Canceled);
        }
        self.send(&grammar::build_event(event), deadline)?;
        self.published_original = Some(event.to_vec());
        permit.finish(if self.class == evidence::EvidenceClass::LocalFlushed {
            crate::socket::hub::WriteState::Flushed
        } else {
            crate::socket::hub::WriteState::Unknown
        });
        Ok(())
    }
    fn asynchronous(&self) -> bool {
        true
    }
    fn control_pending(&self) -> bool {
        matches!(self.fault, Fault::PendingWithoutFlush)
            || self.incoming.iter().any(|m| {
                matches!(
                    m,
                    LinkStep::Written(
                        ControlWrite::Request(_) | ControlWrite::Authentication(_),
                        _
                    )
                )
            })
    }
    fn send(&mut self, raw: &[u8], _: Deadline) -> Result<(), LinkError> {
        let v: Value = serde_json::from_slice(raw).unwrap();
        self.sent.lock().unwrap().push(v.clone());
        match v[0].as_str().unwrap() {
            "REQ" => {
                self.requests += 1;
                let id = SubscriptionId::from_wire(v[1].as_str().unwrap().as_bytes()).unwrap();
                assert_eq!(v[2]["limit"], 1);
                assert_eq!(v[2]["authors"].as_array().unwrap().len(), 1);
                assert!(v[2].get("#c").is_some());
                assert!(
                    v[2].get("ids").is_none()
                        && v[2].get("since").is_none()
                        && v[2].get("until").is_none()
                );
                if self.class == evidence::EvidenceClass::LocalFlushed
                    && !matches!(
                        self.fault,
                        Fault::BeforeFlush
                            | Fault::LateFlush
                            | Fault::PendingWithoutFlush
                            | Fault::NotAdmitted
                    )
                {
                    self.incoming.push_back(LinkStep::Written(
                        ControlWrite::Request(id),
                        crate::elapsed::Instant::now().unwrap(),
                    ));
                }
                if matches!(self.fault, Fault::AlwaysRetire)
                    || (matches!(self.fault, Fault::RetireOnce) && self.requests == 1)
                {
                    // The scheduler can retire a request after a partial head.
                    // Its delayed EOSE must not complete the replacement read.
                    if let Some(event) = self
                        .published
                        .as_ref()
                        .or(self.old.as_ref())
                        .map(|v| serde_json::from_slice::<Value>(v).unwrap())
                    {
                        self.push(json!(["EVENT", v[1], event]));
                    }
                    self.incoming.push_back(LinkStep::Retired(id));
                    self.push(json!(["EOSE", v[1]]));
                    return Ok(());
                }
                if self.requests == 1 && matches!(self.fault, Fault::Auth | Fault::AuthRefused) {
                    self.push(json!(["AUTH", "challenge"]));
                    // A stale empty reply must not complete the replacement request.
                    self.push(json!(["EOSE", v[1]]));
                    return Ok(());
                }
                let readback = self.published.is_some();
                let value = if readback {
                    match self.fault {
                        Fault::NoReadback => None,
                        Fault::OldReadback => self.old.clone(),
                        _ => self.published.clone(),
                    }
                } else {
                    self.old.clone()
                };
                if let Some(event) = value {
                    let event: Value = serde_json::from_slice(&event).unwrap();
                    self.push(json!(["EVENT", v[1], event]));
                    if matches!(self.fault, Fault::Duplicate) {
                        self.push(json!(["EVENT", v[1], event]));
                    }
                }
                if !matches!(self.fault, Fault::NoEose) {
                    self.push(match self.fault {
                        Fault::AuthHidden => json!(["EOSE", v[1], ["auth"]]),
                        Fault::More => json!(["EOSE", v[1], ["more"]]),
                        _ => json!(["EOSE", v[1]]),
                    });
                }
                if self.class == evidence::EvidenceClass::LocalFlushed
                    && matches!(self.fault, Fault::LateFlush)
                {
                    self.incoming.push_back(LinkStep::Written(
                        ControlWrite::Request(id),
                        crate::elapsed::Instant::now().unwrap(),
                    ));
                }
            }
            "EVENT" => {
                self.published = Some(serde_json::to_vec(&v[1]).unwrap());
                // Unrelated ACK never satisfies the intended publication.
                self.push(json!(["OK", "11".repeat(32), true, ""]));
                if !matches!(self.fault, Fault::NoAck) {
                    self.push(json!(["OK", v[1]["id"], true, ""]));
                }
            }
            "AUTH" => {
                let id = Vec::<u8>::from_hex(v[1]["id"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                if self.class == evidence::EvidenceClass::LocalFlushed {
                    self.incoming.push_back(LinkStep::Written(
                        ControlWrite::Authentication(id),
                        crate::elapsed::Instant::now().unwrap(),
                    ));
                }
                self.push(json!([
                    "OK",
                    v[1]["id"],
                    !matches!(self.fault, Fault::AuthRefused),
                    ""
                ]));
            }
            "CLOSE" => {}
            other => panic!("unexpected {other}"),
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        let step = self.incoming.pop_front().unwrap_or(LinkStep::Quiet);
        if matches!(step, LinkStep::Written(..)) && matches!(self.fault, Fault::RevokeOnWritten) {
            self.authority.revoke();
        }
        if let LinkStep::Written(control, _) = step {
            if let Some(at) = self.evidence.iter().position(|(c, _)| *c == control) {
                let (_, ticket) = self.evidence.remove(at);
                if self.class == evidence::EvidenceClass::LocalFlushed {
                    ticket.local_flushed().unwrap();
                }
            }
        }
        Ok(step)
    }
}

#[path = "tally_evidence_tests.rs"]
mod evidence_contract;
#[path = "tally_observation_tests.rs"]
mod observations;
#[path = "tally_publication_admission_tests.rs"]
mod publication_admission;
#[path = "tally_socket_outage_tests.rs"]
mod socket_outage;
impl Fixture {
    fn config(&self, mode: Mode) -> Config<'_> {
        Config {
            policy: &self.policy,
            stream: &self.stream,
            owner: 1,
            window: Window {
                table_created: 1,
                backdate_margin: 0,
                now: u64::from(self.state.timestamp) + 100,
            },
            mode,
        }
    }
    fn links(&self, old: bool, fault: Fault) -> Vec<Link> {
        let event = old.then(|| self.original(&self.state, 10).event().to_vec());
        self.policy
            .relays
            .iter()
            .enumerate()
            .map(|(i, url)| Link::new(url, event.clone(), if i == 0 { Fault::None } else { fault }))
            .collect()
    }
    fn next(&self, e: &Exchange<Link>, old: bool) -> Original {
        let mut state = if old {
            successor(&self.state, 0)
        } else {
            self.state.clone()
        };
        state.runtime = e.runtime();
        state.attempt = e.attempt();
        self.original(&state, 20)
    }
    fn drive(
        &self,
        e: &mut Exchange<Link>,
        ledger: &mut Ledger,
        target: Progress,
        entropy: &mut Random,
    ) -> Result<bool, Error> {
        for _ in 0..30 {
            if e.step(
                ledger,
                &self.publisher,
                u64::from(self.state.timestamp),
                entropy,
            )? == target
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[test]
fn tally_exchange_requires_all_acks_and_exact_current_slot_readbacks() {
    let f = Fixture::new();
    for fault in [
        Fault::None,
        Fault::NoAck,
        Fault::NoReadback,
        Fault::OldReadback,
        Fault::NoEose,
        Fault::Duplicate,
        Fault::BeforeFlush,
        Fault::AuthHidden,
        Fault::More,
    ] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, fault),
                &mut entropy,
            )
            .unwrap();
        let recovered = f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy);
        let mut passed = false;
        if recovered == Ok(true) {
            let original = f.next(&e, true);
            e.publish(&mut ledger, original).unwrap();
            if f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy) == Ok(true) {
                let confirmation = e.finish(&mut ledger).unwrap();
                assert_eq!(confirmation.check(&ledger).unwrap().sequence, 2);
                let read = ledger.checkpoint_read(f.scope()).unwrap();
                let facts = read.current(&ledger).unwrap();
                assert!(confirmation.check_read(facts).is_ok());
                let mut foreign = facts.clone();
                foreign.history[0] ^= 1;
                assert_eq!(confirmation.check_read(&foreign), Err(Error::Closed));
                let mut foreign = facts.clone();
                foreign.scope.0[0] ^= 1;
                assert_eq!(confirmation.check_read(&foreign), Err(Error::Closed));
                let mut held = facts.clone();
                held.held = true;
                assert_eq!(confirmation.check_read(&held), Err(Error::Closed));
                let mut unconfirmed = facts.clone();
                unconfirmed.slot.confirmed = None;
                assert_eq!(confirmation.check_read(&unconfirmed), Err(Error::Closed));
                passed = true;
            }
        }
        assert_eq!(passed, matches!(fault, Fault::None | Fault::More));
        assert_eq!(
            ledger
                .tally_checkpoint_slot(f.scope())
                .unwrap()
                .confirmed
                .is_some(),
            passed
        );
    }
}

#[test]
fn tally_exchange_async_checkpoint_never_publishes_before_receipt_or_after_revocation() {
    for stop in 0..4 {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut exchange = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(
                &mut exchange,
                &mut ledger,
                Progress::Recovered,
                &mut entropy
            ),
            Ok(true)
        );
        let original = f.next(&exchange, true);
        let id = original.id();
        let bytes = original.event().to_vec();
        let deadline = exchange.expires;
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let mut flight = exchange
            .start_publish(&mut ledger, original)
            .unwrap()
            .dispatch(lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..20 {
            assert!(flight.poll().is_pending());
            assert!(exchange.routes.iter().all(|r| r.link.published.is_none()
                && r.link.published_original.is_none()
                && r.permit.is_none()));
            assert_eq!(exchange.expires, deadline);
        }
        if stop == 1 {
            exchange.writer.authority.revoke();
        }
        if stop == 2 {
            exchange.expires = crate::elapsed::Deadline::expired();
        }
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match flight.poll() {
                std::task::Poll::Ready(result) => {
                    result.unwrap().complete(&mut ledger).unwrap();
                    break;
                }
                std::task::Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        let slot = ledger.tally_checkpoint_slot(f.scope()).unwrap();
        assert_eq!(slot.prepared.unwrap().event(), id);
        assert!(slot.confirmed.is_none());
        let result = if stop == 3 {
            exchange.step(
                &mut ledger,
                &Signer(secret(777)),
                u64::from(f.state.timestamp),
                &mut entropy,
            )
        } else {
            exchange.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy,
            )
        };
        if stop == 0 {
            assert_eq!(result, Ok(Progress::Waiting));
            assert_eq!(exchange.expires, deadline);
            assert!(exchange
                .routes
                .iter()
                .all(|r| r.link.published_original.as_ref() == Some(&bytes)));
            assert_eq!(
                f.drive(
                    &mut exchange,
                    &mut ledger,
                    Progress::Confirmed,
                    &mut entropy
                ),
                Ok(true)
            );
            assert_eq!(
                exchange
                    .finish(&mut ledger)
                    .unwrap()
                    .event(&ledger)
                    .unwrap(),
                id
            );
        } else {
            assert!(result.is_err());
            assert!(exchange.routes.iter().all(|r| r.link.published.is_none()
                && r.link.published_original.is_none()
                && r.permit.is_none()));
            assert!(exchange.finish(&mut ledger).is_err());
        }
    }
}

#[test]
fn tally_exchange_async_confirmation_never_restores_expired_or_revoked_authority() {
    for stop in [
        "none",
        "writer",
        "deadline",
        "connection",
        "publisher",
        "pending",
        "unwritten",
    ] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut exchange = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(
                &mut exchange,
                &mut ledger,
                Progress::Recovered,
                &mut entropy
            ),
            Ok(true)
        );
        let original = f.next(&exchange, true);
        let id = original.id();
        exchange.publish(&mut ledger, original).unwrap();
        assert_eq!(
            f.drive(
                &mut exchange,
                &mut ledger,
                Progress::Confirmed,
                &mut entropy
            ),
            Ok(true)
        );
        assert!(ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .confirmed
            .is_none());
        if stop == "unwritten" {
            assert!(exchange.finish_recorded(&ledger).is_err());
            continue;
        }
        let deadline = exchange.expires;
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let mut flight = exchange
            .start_confirmation(&mut ledger)
            .unwrap()
            .dispatch(lane);
        observed.recv_timeout(Duration::from_secs(2)).unwrap();
        for _ in 0..20 {
            assert!(flight.poll().is_pending());
            assert_eq!(exchange.expires, deadline);
            assert_eq!(ledger.ensure_usable(), Err(LedgerError::Pending));
        }
        if stop == "writer" {
            exchange.writer.authority.revoke();
        }
        if stop == "deadline" {
            exchange.expires = crate::elapsed::Deadline::expired();
        }
        if stop == "connection" {
            exchange.routes[0].connection.revoke();
        }
        let mut exchange = if stop == "pending" {
            assert!(exchange.finish_recorded(&ledger).is_err());
            None
        } else {
            Some(exchange)
        };
        release.send(()).unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match flight.poll() {
                std::task::Poll::Ready(result) => {
                    result.unwrap().complete(&mut ledger).unwrap();
                    break;
                }
                std::task::Poll::Pending => {
                    assert!(Instant::now() < until);
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(
            ledger
                .tally_checkpoint_slot(f.scope())
                .unwrap()
                .confirmed
                .unwrap()
                .event(),
            id
        );
        let Some(mut exchange) = exchange.take() else {
            continue;
        };
        let result = if stop == "publisher" {
            exchange.step(
                &mut ledger,
                &Signer(secret(777)),
                u64::from(f.state.timestamp),
                &mut entropy,
            )
        } else {
            exchange.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy,
            )
        };
        if stop == "none" {
            assert_eq!(result, Ok(Progress::Confirmed));
            assert_eq!(exchange.expires, deadline);
            assert_eq!(
                exchange
                    .finish_recorded(&ledger)
                    .unwrap()
                    .event(&ledger)
                    .unwrap(),
                id
            );
        } else {
            assert!(result.is_err(), "{stop}");
            assert!(exchange.finish_recorded(&ledger).is_err(), "{stop}");
        }
    }
}

#[test]
fn tally_exchange_empty_reads_can_only_bootstrap_fresh_no_delta_supply() {
    let f = Fixture::new();
    for mode in [Mode::FreshSupply, Mode::ExistingResources] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(mode),
                &ledger,
                f.links(false, Fault::None),
                &mut entropy,
            )
            .unwrap();
        let result = f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy);
        if mode == Mode::ExistingResources {
            assert_eq!(result, Err(Error::Incomplete));
            continue;
        }
        assert_eq!(result, Ok(true));
        let original = f.next(&e, false);
        e.publish(&mut ledger, original).unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
            Ok(true)
        );
        assert!(e.finish(&mut ledger).unwrap().check(&ledger).is_ok());
    }
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::FreshSupply),
            &ledger,
            f.links(false, Fault::None),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    let mut state = f.state.clone();
    state.runtime = e.runtime();
    state.attempt = e.attempt();
    state.windows[0].unavailable = 1;
    state.delta = vec![Delta {
        header: state.windows[0].header,
        mask: 1,
    }];
    state.context = [1; 32];
    state.plan = [2; 32];
    assert_eq!(
        e.publish(&mut ledger, f.original(&state, 22)),
        Err(Error::Binding)
    );
}

#[test]
fn tally_exchange_authentication_restarts_reads_and_rejects_refusal() {
    let f = Fixture::new();
    for fault in [Fault::Auth, Fault::AuthRefused] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let links = f.links(true, fault);
        let sent = links[1].sent.clone();
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links,
                &mut entropy,
            )
            .unwrap();
        let result = f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy);
        assert_eq!(
            result,
            if matches!(fault, Fault::Auth) {
                Ok(true)
            } else {
                Err(Error::Authentication)
            }
        );
        assert_eq!(
            sent.lock()
                .unwrap()
                .iter()
                .filter(|v| v[0] == "AUTH")
                .count(),
            1
        );
        if result == Ok(true) {
            let original = f.next(&e, true);
            e.publish(&mut ledger, original).unwrap();
            assert_eq!(
                f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
                Ok(true)
            );
        }
    }
}

/// Drive a new exchange to the point where every relay has returned the
/// reservation. Nothing has been recorded locally yet.
fn at_the_barrier(
    f: &Fixture,
    ledger: &mut Ledger,
    owner: &Authority,
    mode: Mode,
    entropy: &mut Random,
) -> Exchange<Link> {
    let old = mode == Mode::ExistingResources;
    let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
    let mut e = writer
        .begin(f.config(mode), ledger, f.links(old, Fault::None), entropy)
        .unwrap();
    assert_eq!(
        f.drive(&mut e, ledger, Progress::Recovered, entropy),
        Ok(true)
    );
    let original = f.next(&e, old);
    e.publish(ledger, original).unwrap();
    assert_eq!(
        f.drive(&mut e, ledger, Progress::Confirmed, entropy),
        Ok(true)
    );
    e
}

#[test]
fn tally_exchange_confirmation_revokes_with_owner_host_signal_or_deadline() {
    let f = Fixture::new();
    for cause in ["owner", "flight", "host", "deadline"] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let owner = Authority::adopted();
        let mut entropy = Random(40);
        let e = at_the_barrier(
            &f,
            &mut ledger,
            &owner,
            Mode::ExistingResources,
            &mut entropy,
        );
        let mut proof = e.finish(&mut ledger).unwrap();
        assert!(proof.check(&ledger).is_ok());
        let read = ledger.checkpoint_read(f.scope()).unwrap();
        match cause {
            "owner" => owner.revoke(),
            "flight" => proof.exchange.flight.0.revoke(),
            "host" => proof.exchange.routes[1].link.host.revoke(),
            _ => proof.exchange.expires = crate::elapsed::Deadline::expired(),
        }
        assert_eq!(proof.check(&ledger), Err(Error::Closed), "{cause}");
        // No storage mutation occurred. A revision-valid durable read must
        // still fail when owner, host or original deadline is gone.
        assert_eq!(
            proof.check_read(read.current(&ledger).unwrap()),
            Err(Error::Closed),
            "{cause}"
        );
        assert!(!proof.locally_live(), "{cause}");
        assert_eq!(proof.with_private_entry(|| ()), None, "{cause}");
        assert!(ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .confirmed
            .is_some());
    }
}

/// Once every relay has returned the reservation, the attempt reads nothing
/// more from its relays, so a relay's socket can no longer tell it anything.
#[test]
fn tally_exchange_confirmed_signing_is_not_judged_by_relay_sockets() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let owner = Authority::adopted();
    let mut entropy = Random(40);
    let e = at_the_barrier(
        &f,
        &mut ledger,
        &owner,
        Mode::ExistingResources,
        &mut entropy,
    );
    let deadline = e.expires;
    let proof = e.finish(&mut ledger).unwrap();
    let read = ledger.checkpoint_read(f.scope()).unwrap();
    for route in &proof.exchange.routes {
        route.link.authority.revoke();
    }
    assert_eq!(proof.check(&ledger).unwrap().sequence, 2);
    assert!(proof.check_read(read.current(&ledger).unwrap()).is_ok());
    assert!(proof.locally_live());
    assert_eq!(proof.with_private_entry(|| 7), Some(7));
    assert_eq!(proof.exchange.expires, deadline);
    // Everything else that stops an attempt still does.
    owner.revoke();
    assert_eq!(proof.check(&ledger), Err(Error::Closed));
    assert_eq!(proof.with_private_entry(|| 7), None);
}

/// The steps between the barrier and the recorded confirmation neither read a
/// relay nor depend on one. A relay's late challenge used to end the attempt
/// when the storage worker was busy at this point.
#[test]
fn tally_exchange_confirmed_signing_stops_reading_relays() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let owner = Authority::adopted();
    let mut entropy = Random(40);
    let mut e = at_the_barrier(
        &f,
        &mut ledger,
        &owner,
        Mode::ExistingResources,
        &mut entropy,
    );
    let id = e.intended.as_ref().unwrap().id();
    e.routes[0].link.push(json!(["AUTH", "late-challenge"]));
    e.routes[1]
        .link
        .incoming
        .push_back(LinkStep::Message(b"not a relay message".to_vec()));
    e.routes[1].link.authority.revoke();
    let queued: Vec<_> = e.routes.iter().map(|r| r.link.incoming.len()).collect();
    let messages = e.messages;
    for _ in 0..3 {
        assert_eq!(
            e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy
            ),
            Ok(Progress::Confirmed)
        );
    }
    assert_eq!(
        e.routes
            .iter()
            .map(|r| r.link.incoming.len())
            .collect::<Vec<_>>(),
        queued,
        "a confirmed attempt takes nothing more from a relay"
    );
    assert_eq!(e.messages, messages);
    assert!(e.needs_confirmation_write());
    let proof = e.finish(&mut ledger).unwrap();
    assert_eq!(proof.event(&ledger).unwrap(), id);
    assert_eq!(proof.with_private_entry(|| 7), Some(7));
}

/// A host signal counts at every step, including the two between the barrier
/// and the recorded confirmation.
#[test]
fn tally_exchange_host_signal_between_the_barrier_and_the_record_ends_signing() {
    let f = Fixture::new();
    for recording in [false, true] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let owner = Authority::adopted();
        let mut entropy = Random(40);
        let mut e = at_the_barrier(
            &f,
            &mut ledger,
            &owner,
            Mode::ExistingResources,
            &mut entropy,
        );
        if recording {
            e.start_confirmation(&mut ledger)
                .unwrap()
                .write()
                .complete(&mut ledger)
                .unwrap();
        }
        e.routes[0].link.host.revoke();
        assert_eq!(
            e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy
            ),
            Err(Error::Closed),
            "recording={recording}"
        );
        assert!(e.finish(&mut ledger).is_err(), "recording={recording}");
    }
}

/// Before the barrier the rule is unchanged: every relay's socket must stay
/// live until it has returned the reservation.
#[test]
fn tally_exchange_socket_loss_before_the_barrier_still_ends_signing() {
    let f = Fixture::new();
    for phase in ["recovered", "publishing", "readback"] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        if phase != "recovered" {
            let original = f.next(&e, true);
            e.publish(&mut ledger, original).unwrap();
        }
        let lost = if phase == "readback" {
            // The first relay has returned the reservation in full and the
            // second has not finished. The first one's socket still counts:
            // the barrier is every relay, not each relay in turn.
            e.routes[1].link.fault = Fault::NoEose;
            assert_eq!(
                f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
                Ok(false)
            );
            assert_eq!(e.phase, Phase::Readback);
            assert!(e.routes[0].done && e.routes[0].result.is_some());
            assert!(!e.routes[1].done);
            0
        } else {
            1
        };
        e.routes[lost].link.authority.revoke();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
            Err(Error::Closed),
            "{phase}"
        );
        assert!(e.finish(&mut ledger).is_err(), "{phase}");
    }
}

/// Only a signing attempt changes. An exchange that creates or retires supply,
/// or changes the policy, is still judged by its relay sockets throughout.
#[test]
fn tally_exchange_fresh_supply_confirmation_keeps_the_socket_rule() {
    let f = Fixture::new();
    for recorded in [false, true] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let owner = Authority::adopted();
        let mut entropy = Random(40);
        let e = at_the_barrier(&f, &mut ledger, &owner, Mode::FreshSupply, &mut entropy);
        if recorded {
            let proof = e.finish(&mut ledger).unwrap();
            assert!(proof.check(&ledger).is_ok());
            proof.exchange.routes[1].link.authority.revoke();
            assert_eq!(proof.check(&ledger), Err(Error::Closed));
            assert!(!proof.locally_live());
            assert_eq!(proof.with_private_entry(|| ()), None);
        } else {
            e.routes[1].link.authority.revoke();
            assert!(e.finish(&mut ledger).is_err());
        }
    }
}

#[test]
fn tally_exchange_refuses_missing_routes_wrong_urls_and_unqualified_links() {
    let f = Fixture::new();
    let root = Root::new();
    let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    for cause in 0..3 {
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut links = f.links(true, Fault::None);
        match cause {
            0 => {
                links.pop();
            }
            1 => links[1].url = "wss://new.example/".into(),
            _ => links[1].fault = Fault::NoAuthority,
        }
        assert!(writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links,
                &mut entropy
            )
            .is_err());
    }
}

#[test]
fn tally_exchange_persists_conflicts_and_refuses_all_remote_heads_below_confirmed() {
    let f = Fixture::new();
    for conflict in [false, true] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let old = f.original(&f.state, 10);
        ledger.prepare_tally_checkpoint(&old).unwrap();
        ledger
            .record_tally_confirmation(f.scope(), old.id())
            .unwrap();
        let read = ledger.checkpoint_read(f.scope()).unwrap();
        let newer = f.original(&successor(&f.state, 1), 12);
        ledger.prepare_tally_checkpoint(&newer).unwrap();
        ledger
            .record_tally_confirmation(f.scope(), newer.id())
            .unwrap();
        assert!(read.current(&ledger).is_err());
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut links = f.links(true, Fault::None);
        if conflict {
            links[1].old = Some(f.original(&f.state, 11).event().to_vec());
        }
        let sent = links[0].sent.clone();
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                links,
                &mut entropy,
            )
            .unwrap();
        assert!(f
            .drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy)
            .is_err());
        assert_eq!(
            ledger.tally_checkpoint_hold(f.state.owner).unwrap(),
            conflict
        );
        assert!(!sent.lock().unwrap().iter().any(|v| v[0] == "EVENT"));
    }
}

#[test]
fn tally_exchange_never_uploads_before_recovery_or_rearms_saved_originals() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let links = f.links(true, Fault::None);
    let sent = links[0].sent.clone();
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        e.publish(&mut ledger, f.original(&f.state, 10)),
        Err(Error::Binding)
    );
    assert_eq!(
        e.step(&mut ledger, &f.publisher, 1, &mut entropy),
        Err(Error::Closed)
    );
    assert!(!sent.lock().unwrap().iter().any(|v| v[0] == "EVENT"));
}

struct Relay {
    url: String,
    state: Arc<Mutex<Option<Value>>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Relay {
    fn start(require_auth: bool) -> Self {
        use tokio_tungstenite::tungstenite::{self, Message};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("ws://{}/", listener.local_addr().unwrap());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state = Arc::new(Mutex::new(None::<Value>));
        let (stopped, stored) = (stop.clone(), state.clone());
        let thread = std::thread::spawn(move || {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("{e}"),
                }
                if stopped.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            socket
                .get_mut()
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut authenticated = !require_auth;
            while !stopped.load(Ordering::Acquire) {
                match socket.read() {
                    Ok(Message::Text(raw)) => {
                        let v: Value = serde_json::from_str(&raw).unwrap();
                        let mut replies = vec![];
                        match v[0].as_str().unwrap() {
                            "REQ" => {
                                assert_eq!(v[2]["limit"], 1);
                                assert!(v[2].get("#c").is_some() && v[2].get("ids").is_none());
                                if !authenticated {
                                    replies.push(json!(["AUTH", "checkpoint-read"]));
                                    replies.push(json!([
                                        "CLOSED",
                                        v[1],
                                        "auth-required: authentication needed"
                                    ]));
                                } else {
                                    if let Some(head) = stored.lock().unwrap().clone() {
                                        replies.push(json!(["EVENT", v[1], head]));
                                    }
                                    replies.push(json!(["EOSE", v[1]]));
                                }
                            }
                            "AUTH" => {
                                let event: nostr::event::Event =
                                    serde_json::from_value(v[1].clone()).unwrap();
                                event.verify().unwrap();
                                assert_eq!(event.kind.as_u16(), crate::socket::auth::AUTH_KIND);
                                assert!(v[1]["tags"]
                                    .as_array()
                                    .unwrap()
                                    .iter()
                                    .any(|tag| tag == &json!(["challenge", "checkpoint-read"])));
                                authenticated = true;
                                replies.push(json!(["OK", v[1]["id"], true, ""]));
                            }
                            "EVENT" => {
                                assert!(authenticated);
                                let event: nostr::event::Event =
                                    serde_json::from_value(v[1].clone()).unwrap();
                                event.verify().unwrap();
                                *stored.lock().unwrap() = Some(v[1].clone());
                                replies.push(json!(["OK", v[1]["id"], true, ""]));
                            }
                            "CLOSE" => {}
                            other => panic!("unexpected {other}"),
                        }
                        for reply in replies {
                            // Split a valid server frame across TCP writes. The
                            // 1ms idle poll must not become its message deadline.
                            use std::io::Write;
                            let body = reply.to_string().into_bytes();
                            let mut rest = Vec::new();
                            if body.len() < 126 {
                                rest.push(body.len() as u8);
                            } else {
                                rest.push(126);
                                rest.extend((body.len() as u16).to_be_bytes());
                            }
                            rest.extend(body);
                            if socket.get_mut().write_all(&[0x81]).is_err() {
                                return;
                            }
                            std::thread::sleep(Duration::from_millis(20));
                            if socket.get_mut().write_all(&rest).is_err() {
                                return;
                            }
                        }
                    }
                    Ok(Message::Ping(_)) => {
                        let _ = socket.flush();
                    }
                    Ok(Message::Close(_)) => break,
                    Ok(_) => {}
                    Err(tungstenite::Error::Io(e))
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            state,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl Relay {
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}
fn socket_roundtrip<L: RelayLink>(f: &Fixture, links: Vec<L>, owner: Authority) {
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links,
            &mut entropy,
        )
        .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deadline = Instant::now() + Duration::from_secs(10);
    while e
        .step(&mut ledger, &f.publisher, now, &mut entropy)
        .unwrap()
        != Progress::Recovered
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut state = successor(&f.state, 0);
    state.runtime = e.runtime();
    state.attempt = e.attempt();
    e.publish(&mut ledger, f.original(&state, 20)).unwrap();
    while e
        .step(&mut ledger, &f.publisher, now, &mut entropy)
        .unwrap()
        != Progress::Confirmed
    {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(5));
    }
    let confirmation = e.finish(&mut ledger).unwrap();
    assert_eq!(confirmation.check(&ledger).unwrap().sequence, 2);
    owner.revoke();
    assert_eq!(confirmation.check(&ledger), Err(Error::Closed));
}

#[test]
fn tally_exchange_actual_shared_and_direct_websocket_roundtrips() {
    use crate::socket::hub::{link::SharedLink, SharedRelayHub};
    for auth in [false, true] {
        let mut relays = [Relay::start(auth), Relay::start(auth)];
        relays.sort_by(|a, b| a.url.cmp(&b.url));
        let mut f = Fixture::new();
        f.policy.relays = relays.iter().map(|r| r.url.clone()).collect();
        f.state.policy = f.policy.id().unwrap();
        for relay in &relays {
            *relay.state.lock().unwrap() =
                Some(serde_json::from_slice(f.original(&f.state, 10).event()).unwrap());
        }
        let owner = Authority::adopted();

        let hub = SharedRelayHub::isolated().unwrap();
        let links = relays
            .iter()
            .map(|r| SharedLink::from_port(hub.attach(&r.url, owner.clone()).unwrap()))
            .collect::<Vec<_>>();
        let until = Instant::now() + Duration::from_secs(5);
        while !links.iter().all(|l| l.observation_authority().is_some()) {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        socket_roundtrip(
            &f,
            links
                .into_iter()
                .map(crate::table::runtime::RuntimeLink::new)
                .collect(),
            owner,
        );
        hub.revoke();
    }
}

#[test]
fn tally_exchange_owner_close_cancels_already_queued_publication_before_codec_entry() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let owner = Authority::adopted();
    let mut writer = Writer::new([90; 32], owner.clone()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::HoldWrite),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    let original = f.next(&e, true);
    e.publish(&mut ledger, original).unwrap();
    let queued = e.routes[1].permit.as_ref().unwrap().clone();
    assert!(queued.first_started_at().is_none());
    owner.revoke();
    assert!(!queued.start());
    assert_eq!(
        e.step(&mut ledger, &f.publisher, 1, &mut entropy),
        Err(Error::Closed)
    );
    assert!(ledger
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .prepared
        .is_some());
    assert!(ledger
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .confirmed
        .is_none());
}

#[test]
fn tally_exchange_transport_alias_uses_actual_connection_spelling_for_auth() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut links = f.links(true, Fault::Auth);
    links[1].url = "wss://r2.example:443".into();
    let sent = links[1].sent.clone();
    let mut exchange = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        f.drive(
            &mut exchange,
            &mut ledger,
            Progress::Recovered,
            &mut entropy
        ),
        Ok(true)
    );
    let messages = sent.lock().unwrap();
    let auth = messages.iter().find(|v| v[0] == "AUTH").unwrap();
    assert!(auth[1]["tags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == &json!(["relay", "wss://r2.example:443"])));
}

#[test]
fn tally_writer_lease_survives_controller_turns_and_confirmation() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut entropy = Random(40);
    let owner = super::super::tally_supply::Owner::new(&mut entropy).unwrap();
    let mut other = Writer::for_owner(&owner).unwrap();
    // The short-lived controller borrow ends here; the transaction retains
    // ownership of the writer, transport and encryption context.
    let mut exchange = {
        let mut writer = Writer::for_owner(&owner).unwrap();
        writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::None),
                &mut entropy,
            )
            .unwrap()
    };
    assert!(matches!(
        other.begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy
        ),
        Err(Error::Closed)
    ));
    assert_eq!(
        f.drive(
            &mut exchange,
            &mut ledger,
            Progress::Recovered,
            &mut entropy
        ),
        Ok(true)
    );
    let next = f.next(&exchange, true);
    exchange.publish(&mut ledger, next).unwrap();
    assert_eq!(
        f.drive(
            &mut exchange,
            &mut ledger,
            Progress::Confirmed,
            &mut entropy
        ),
        Ok(true)
    );
    let proof = exchange.finish(&mut ledger).unwrap();
    assert!(proof.check(&ledger).is_ok());
    assert!(matches!(
        other.begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy
        ),
        Err(Error::Closed)
    ));
    drop(proof);
    let reopened = other
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy,
        )
        .unwrap();
    owner.close();
    drop(reopened);
    assert!(matches!(
        other.begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy
        ),
        Err(Error::Closed)
    ));
}

#[test]
fn tally_writer_failed_begin_releases_lease_but_live_exchange_does_not() {
    let f = Fixture::new();
    let root = Root::new();
    let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut entropy = Random(40);
    let owner = super::super::tally_supply::Owner::new(&mut entropy).unwrap();
    let mut writer = Writer::for_owner(&owner).unwrap();
    assert!(matches!(
        writer.begin(
            f.config(Mode::FreshSupply),
            &ledger,
            Vec::<Link>::new(),
            &mut entropy
        ),
        Err(Error::Binding)
    ));
    let exchange = writer
        .begin(
            f.config(Mode::FreshSupply),
            &ledger,
            f.links(false, Fault::None),
            &mut entropy,
        )
        .unwrap();
    assert!(matches!(
        writer.begin(
            f.config(Mode::FreshSupply),
            &ledger,
            f.links(false, Fault::None),
            &mut entropy
        ),
        Err(Error::Closed)
    ));
    drop(exchange);
    assert!(writer
        .begin(
            f.config(Mode::FreshSupply),
            &ledger,
            f.links(false, Fault::None),
            &mut entropy
        )
        .is_ok());
}

#[test]
fn tally_exchange_fresh_supply_cannot_carry_old_windows_after_detected_history_loss() {
    let f = Fixture::new();
    for empty in [true, false] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let old = f.original(&f.state, 10);
        ledger.prepare_tally_checkpoint(&old).unwrap();
        ledger
            .record_tally_confirmation(f.scope(), old.id())
            .unwrap();
        let prior = successor(&f.state, 1);
        let newer = f.original(&prior, 12);
        ledger.prepare_tally_checkpoint(&newer).unwrap();
        ledger
            .record_tally_confirmation(f.scope(), newer.id())
            .unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let links = f.links(!empty, Fault::None);
        let sent = links[0].sent.clone();
        let mut e = writer
            .begin(f.config(Mode::FreshSupply), &ledger, links, &mut entropy)
            .unwrap();
        assert_eq!(
            f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
            Ok(true)
        );
        assert!(!e.can_retain_supply(&ledger).unwrap());
        let mut state = successor(&prior, 1);
        state.runtime = e.runtime();
        state.attempt = e.attempt();
        state.delta.clear();
        state.context = [0; 32];
        state.plan = [0; 32];
        assert_eq!(
            e.publish(&mut ledger, f.original(&state, 22)),
            Err(Error::Incomplete)
        );
        assert!(!sent.lock().unwrap().iter().any(|v| v[0] == "EVENT"));
    }
}

#[test]
fn tally_peer_refresh_authenticates_locally_and_cannot_create_private_authority() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    ledger
        .select_proposal_policy(f.policy.configuration)
        .unwrap();
    ledger.test_wallet_context(f.policy.wallet, 2, f.policy.roster.len() as u8);
    let reader = PublisherKey::derive(&secret(2000), &[73; 32], &f.policy.wallet).unwrap();
    assert_eq!(reader.public().serialize(), f.policy.roster[0].1);
    let owner = super::super::tally_supply::Owner::new(&mut Random(90)).unwrap();
    let mut writer = Writer::for_owner(&owner).unwrap();
    let mut entropy = Random(50);
    let links = f.links(true, Fault::Auth);
    let sent = links[1].sent.clone();
    let mut config = f.config(Mode::PeerInventory { reader: 0 });
    config.owner = 1;
    let mut e = writer.begin(config, &ledger, links, &mut entropy).unwrap();
    for _ in 0..30 {
        if e.step(
            &mut ledger,
            &reader,
            u64::from(f.state.timestamp),
            &mut entropy,
        )
        .unwrap()
            == Progress::Recovered
        {
            break;
        }
    }
    assert!(e.recovered_signing(&ledger).is_err());
    assert!(ledger
        .tally_checkpoint_slot(f.scope())
        .unwrap()
        .latest()
        .unwrap()
        .is_none());
    let proof = e.finish_peer(&ledger).unwrap();
    assert!(proof.read_checkpoint(&ledger).is_some());
    let pubhex = event::lower_hex(&reader.public().serialize());
    assert!(sent
        .lock()
        .unwrap()
        .iter()
        .any(|v| v[0] == "AUTH" && v[1]["pubkey"] == pubhex));
    assert!(!sent.lock().unwrap().iter().any(|v| v[0] == "EVENT"));
    // Advisory receipts do not hold the exclusive private writer lease.
    let mut other = Writer::for_owner(&owner).unwrap();
    assert!(other
        .begin(
            f.config(Mode::FreshSupply),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy
        )
        .is_ok());
    owner.close();
    assert!(proof.read_checkpoint(&ledger).is_none());
}

#[test]
fn tally_indexed_transport_admission_is_opt_in_and_preserves_exact_signature_tags() {
    let f = Fixture::new();
    let original = f.original(&f.state, 10);
    let window = f.config(Mode::ExistingResources).window;
    let mut ordinary = crate::addressing::TableStream::participants(
        f.publisher.public(),
        vec![f.publisher.public()],
    )
    .unwrap();
    assert!(event::admit(original.event(), &ordinary, window).is_err());
    ordinary.enable_tally_index();
    assert!(event::admit(original.event(), &ordinary, window).is_ok());
    let mut changed: Value = serde_json::from_slice(original.event()).unwrap();
    changed["tags"][0][1] = Value::String("00".repeat(32));
    assert!(event::admit(&serde_json::to_vec(&changed).unwrap(), &ordinary, window).is_err());
    changed["tags"] = json!([["c", "00".repeat(32)], ["other", "x"]]);
    assert!(event::admit(&serde_json::to_vec(&changed).unwrap(), &ordinary, window).is_err());
    let mut wrong = f.policy.clone();
    wrong.history[0] ^= 1;
    assert!(tally::open_original(
        original.event(),
        &f.stream,
        &wrong,
        1,
        f.publisher.public(),
        window
    )
    .is_err());
}

#[test]
fn tally_exchange_waits_for_real_flush_when_replies_arrive_early() {
    let f = Fixture::new();
    for fault in [Fault::LateFlush, Fault::PendingWithoutFlush] {
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut random = Random(60);
        let mut exchange = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, fault),
                &mut random,
            )
            .unwrap();
        let ready = f
            .drive(&mut exchange, &mut ledger, Progress::Recovered, &mut random)
            .unwrap();
        if matches!(fault, Fault::PendingWithoutFlush) {
            assert!(!ready);
            assert!(exchange.recovered_signing(&ledger).is_err());
            continue;
        }
        assert!(ready);
        let next = f.next(&exchange, true);
        exchange.publish(&mut ledger, next).unwrap();
        assert!(f
            .drive(&mut exchange, &mut ledger, Progress::Confirmed, &mut random)
            .unwrap());
        assert!(exchange.finish(&mut ledger).unwrap().check(&ledger).is_ok());
    }
}

#[test]
fn tally_exchange_restarts_preempted_reads_without_reusing_partial_receipts() {
    let f = Fixture::new();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let mut e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            f.links(true, Fault::RetireOnce),
            &mut entropy,
        )
        .unwrap();
    let expires = e.expires;
    let attempt = e.attempt();
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    assert_eq!(e.expires, expires);
    assert_eq!(e.attempt(), attempt);
    assert!(e
        .routes
        .iter()
        .enumerate()
        .all(|(i, r)| r.link.requests == if i == 0 { 1 } else { 2 }));
    for route in &mut e.routes {
        route.link.requests = 0;
    }
    e.publish(&mut ledger, f.next(&e, true)).unwrap();
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
        Ok(true)
    );
    assert_eq!(e.expires, expires);
    assert_eq!(e.attempt(), attempt);
    assert!(e
        .routes
        .iter()
        .enumerate()
        .all(|(i, r)| r.link.requests == if i == 0 { 1 } else { 2 }));
    e.finish(&mut ledger).unwrap().check(&ledger).unwrap();
}

#[test]
fn tally_exchange_preemption_cannot_renew_deadline_or_exhaust_unbounded_requests() {
    for expire in [false, true] {
        let f = Fixture::new();
        let root = Root::new();
        let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
        let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
        let mut entropy = Random(40);
        let mut e = writer
            .begin(
                f.config(Mode::ExistingResources),
                &ledger,
                f.links(true, Fault::AlwaysRetire),
                &mut entropy,
            )
            .unwrap();
        if expire {
            e.expires = crate::elapsed::Deadline::expired();
        }
        let mut stopped = false;
        for _ in 0..300 {
            match e.step(
                &mut ledger,
                &f.publisher,
                u64::from(f.state.timestamp),
                &mut entropy,
            ) {
                Ok(Progress::Waiting) => {}
                Err(_) => {
                    stopped = true;
                    break;
                }
                other => panic!("preempted reads granted authority: {other:?}"),
            }
        }
        assert!(stopped);
        assert!(e.requests.len() <= 64);
        assert!(ledger
            .tally_checkpoint_slot(f.scope())
            .unwrap()
            .confirmed
            .is_none());
    }
}

#[test]
fn tally_peer_read_window_is_not_invalidated_by_an_unrelated_refill() {
    let mut f = Fixture::new();
    let header = crate::motion::tally_nonce::Header {
        scheme: crate::motion::nonce_window::Scheme::Musig2,
        owner: 1,
        proposer: 0,
        count: 4,
        network: f.policy.network,
        wallet: f.policy.wallet,
        configuration: f.policy.configuration,
        owner_seal: f.policy.roster[1].0,
        publisher: f.policy.roster[1].1,
        history: f.policy.history,
        domain: [42; 32],
        policy: f.policy.id().unwrap(),
        salt: [43; 32],
        generation: 1,
        anchor: f.state.timestamp,
        created_height: 100,
        created_block: [44; 32],
        expires_height: f.policy.timing.expiry(100).unwrap(),
    };
    f.state.windows = vec![crate::motion::tally_checkpoint::Window {
        header: header.id().unwrap(),
        count: header.count,
        unavailable: 1,
    }];
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    ledger
        .select_proposal_policy(f.policy.configuration)
        .unwrap();
    ledger.test_wallet_context(f.policy.wallet, 2, f.policy.roster.len() as u8);
    let reader = PublisherKey::derive(&secret(2000), &[73; 32], &f.policy.wallet).unwrap();
    let owner = super::super::tally_supply::Owner::new(&mut Random(90)).unwrap();
    let mut writer = Writer::for_owner(&owner).unwrap();
    let mut entropy = Random(50);
    let mut config = f.config(Mode::PeerInventory { reader: 0 });
    config.owner = 1;
    let mut e = writer
        .begin(config, &ledger, f.links(true, Fault::None), &mut entropy)
        .unwrap();
    for _ in 0..30 {
        if e.step(
            &mut ledger,
            &reader,
            u64::from(f.state.timestamp),
            &mut entropy,
        )
        .unwrap()
            == Progress::Recovered
        {
            break;
        }
    }
    assert!(e.recovered_signing(&ledger).is_err());
    let mut proof = e.finish_peer(&ledger).unwrap();
    assert_eq!(
        proof.available_mask(&ledger, &header, u32::MAX).unwrap(),
        0b1110
    );
    let mut other = header.clone();
    other.generation += 1;
    other.salt[0] ^= 1;
    let mut next = successor(&f.state, 1);
    next.delta.clear();
    next.context = [0; 32];
    next.plan = [0; 32];
    next.windows.push(crate::motion::tally_checkpoint::Window {
        header: other.id().unwrap(),
        count: other.count,
        unavailable: 0,
    });
    next.windows.sort_by_key(|w| w.header);
    ledger
        .tally_peer_original(&f.policy, &f.stream, 0, &f.original(&next, 80))
        .unwrap();
    assert!(!proof.cache_current(&ledger).unwrap());
    assert_eq!(
        proof.available_mask(&ledger, &header, u32::MAX).unwrap(),
        0b1110,
        "unrelated refill must not invalidate the window actually read"
    );
    assert_eq!(
        proof.available_mask(&ledger, &other, u32::MAX).unwrap(),
        0,
        "a new unread window must not piggyback on an older read"
    );
    assert_eq!(
        proof.available_mask(&ledger, &header, 0b1101).unwrap(),
        0b1100,
        "local and read burns both remain unavailable"
    );
    assert_eq!(
        proof.available_mask(&ledger, &header, 0).unwrap(),
        0,
        "local retirement/conflict/assignment cannot be undone"
    );
    let mut wrong = header.clone();
    wrong.proposer = 1;
    assert!(proof.available_mask(&ledger, &wrong, u32::MAX).is_err());
    proof.exchange.expires = crate::elapsed::Deadline::expired();
    assert_eq!(
        proof.available_mask(&ledger, &header, u32::MAX).unwrap(),
        0,
        "a successor does not renew the read's original deadline"
    );
}

/// The exchange and its fixture, ready to read.
fn begun(f: &Fixture, links: Vec<Link>) -> (Root, Ledger, Exchange<Link>, Random) {
    let root = Root::new();
    let ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let mut writer = Writer::new([90; 32], Authority::adopted()).unwrap();
    let mut entropy = Random(40);
    let e = writer
        .begin(
            f.config(Mode::ExistingResources),
            &ledger,
            links,
            &mut entropy,
        )
        .unwrap();
    (root, ledger, e, entropy)
}

#[test]
fn tally_exchange_one_step_takes_write_notices_and_frames_that_change_nothing() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::None));
    // Each relay holds its request's write notice, its checkpoint and its end of
    // results. Put twenty notices after the write notice, as a busy relay can.
    for route in &mut e.routes {
        for _ in 0..20 {
            let notice = serde_json::to_vec(&json!(["NOTICE", "noise"])).unwrap();
            route.link.incoming.insert(1, LinkStep::Message(notice));
        }
        assert_eq!(route.link.incoming.len(), 23);
    }
    let now = u64::from(f.state.timestamp);
    assert!(matches!(
        e.step_owned(&mut ledger, &f.publisher, now, &mut entropy)
            .unwrap(),
        Turn::Progress(Progress::Waiting)
    ));
    // One step took the write notice and fifteen notices from each relay
    // (DRAIN_PER_ROUTE items), where it used to take one item.
    const { assert!(DRAIN_PER_ROUTE > 1) };
    for route in &e.routes {
        assert_eq!(route.link.incoming.len(), 23 - DRAIN_PER_ROUTE);
    }
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
}

#[test]
fn tally_two_seat_peer_inventory_drains_notices_but_stops_for_original_storage() {
    let mut f = Fixture::new();
    f.policy.roster.truncate(2);
    f.state.policy = f.policy.id().unwrap();
    let root = Root::new();
    let mut ledger = Ledger::open(&root.layout(), &mut OsEntropy).unwrap();
    let reader = PublisherKey::derive(&secret(2000), &[73; 32], &f.policy.wallet).unwrap();
    let owner = super::super::tally_supply::Owner::new(&mut Random(90)).unwrap();
    let mut writer = Writer::for_owner(&owner).unwrap();
    let mut entropy = Random(50);
    let mut e = writer
        .begin(
            f.config(Mode::PeerInventory { reader: 0 }),
            &ledger,
            f.links(true, Fault::None),
            &mut entropy,
        )
        .unwrap();
    for route in &mut e.routes {
        for _ in 0..DRAIN_PER_ROUTE {
            let notice = serde_json::to_vec(&json!(["NOTICE", "noise"])).unwrap();
            route.link.incoming.insert(1, LinkStep::Message(notice));
        }
    }
    let now = u64::from(f.state.timestamp);
    assert!(matches!(
        e.step_owned(&mut ledger, &reader, now, &mut entropy)
            .unwrap(),
        Turn::Progress(Progress::Waiting)
    ));
    // One notice, the original and EOSE remain on each route after the bounded turn.
    assert!(e.routes.iter().all(|r| r.link.incoming.len() == 3));
    assert!(matches!(
        e.step_owned(&mut ledger, &reader, now, &mut entropy)
            .unwrap(),
        Turn::Peer(_)
    ));
    assert_eq!(e.routes[0].link.incoming.len(), 1);
    assert!(!e.routes[0].done);
    assert!(!e.peer_receipt_ready());
}

#[test]
fn tally_exchange_finished_route_takes_one_item_per_step() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::None));
    let now = u64::from(f.state.timestamp);
    // Relay 0's end of results is late; relay 1 finishes first.
    let late = e.routes[0].link.incoming.pop_back().unwrap();
    for _ in 0..5 {
        if e.routes[1].done {
            break;
        }
        assert_eq!(
            e.step(&mut ledger, &f.publisher, now, &mut entropy),
            Ok(Progress::Waiting)
        );
    }
    assert!(e.routes[1].done && !e.routes[0].done);
    // A finished relay then sends a notice and a fresh challenge. It takes one
    // item this step, as before, so the challenge cannot reopen it in the step
    // that completes the read.
    e.routes[0].link.incoming.push_back(late);
    e.routes[1].link.push(json!(["NOTICE", "late"]));
    e.routes[1].link.push(json!(["AUTH", "late"]));
    let sent = e.routes[1].link.sent.lock().unwrap().len();
    assert!(matches!(
        e.step_owned(&mut ledger, &f.publisher, now, &mut entropy)
            .unwrap(),
        Turn::Progress(Progress::Recovered)
    ));
    assert_eq!(e.routes[1].link.sent.lock().unwrap().len(), sent);
    assert_eq!(e.routes[1].link.incoming.len(), 1);
}

#[test]
fn tally_exchange_never_takes_an_item_after_losing_authority() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::RevokeOnWritten));
    // Relay 0 reports only its write notice and end of results; relay 1's
    // socket closes as its write notice is taken, before its checkpoint.
    e.routes[0].link.incoming.remove(1);
    let now = u64::from(f.state.timestamp);
    assert!(matches!(
        e.step_owned(&mut ledger, &f.publisher, now, &mut entropy),
        Err(Error::Closed)
    ));
    // Its checkpoint and end of results were never taken, so nothing was saved.
    assert_eq!(e.routes[1].link.incoming.len(), 2);
}

#[test]
fn tally_exchange_publishing_route_without_permit_takes_one_item() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::None));
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    e.routes[1]
        .link
        .publication_ready
        .store(false, Ordering::Release);
    e.publish(&mut ledger, f.next(&e, true)).unwrap();
    e.routes[1].link.push(json!(["NOTICE", "one"]));
    e.routes[1].link.push(json!(["NOTICE", "two"]));
    // Relay 0 was admitted and has answered: an OK about another event, then
    // its own acknowledgement.
    assert_eq!(e.routes[0].link.incoming.len(), 2);
    assert!(!e.routes[0].acknowledged);
    let now = u64::from(f.state.timestamp);
    assert!(matches!(
        e.step_owned(&mut ledger, &f.publisher, now, &mut entropy)
            .unwrap(),
        Turn::Progress(Progress::Waiting)
    ));
    // Admitted and still owed its acknowledgement: one step took both OKs.
    assert!(e.routes[0].link.incoming.is_empty());
    assert!(e.routes[0].acknowledged);
    // Not yet admitted to publish: one item this step, as before.
    assert_eq!(e.routes[1].link.incoming.len(), 1);
    e.routes[1]
        .link
        .publication_ready
        .store(true, Ordering::Release);
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Confirmed, &mut entropy),
        Ok(true)
    );
    let confirmation = e.finish(&mut ledger).unwrap();
    assert!(confirmation.check(&ledger).is_ok());
}

#[test]
fn tally_exchange_one_step_takes_the_write_notice_and_the_reply_behind_it() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::None));
    // Each relay has answered in full: its request's write notice, its
    // checkpoint and its end of results are all queued, as they are when the
    // host delivers a whole reply between two steps.
    for route in &e.routes {
        assert_eq!(route.link.incoming.len(), 3);
    }
    let now = u64::from(f.state.timestamp);
    // The first step takes relay 0's write notice and the checkpoint behind it,
    // and hands back that checkpoint's write. One item a step took two steps.
    let Turn::Observation(mut flight) = e
        .step_owned(&mut ledger, &f.publisher, now, &mut entropy)
        .unwrap()
    else {
        panic!("the first step did not reach the reply behind the write notice");
    };
    assert_eq!(
        e.routes[0].link.incoming.len(),
        1,
        "only relay 0's end of results is left"
    );
    assert_eq!(
        e.routes[1].link.incoming.len(),
        3,
        "relay 1 waits for the next step"
    );
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        match flight.poll(&mut ledger) {
            std::task::Poll::Ready(result) => break result.unwrap(),
            std::task::Poll::Pending => {
                assert!(Instant::now() < until);
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
}

#[test]
fn tally_exchange_one_step_takes_at_most_one_frame_for_another_request() {
    let f = Fixture::new();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, f.links(true, Fault::None));
    // Behind each request's write notice: two frames for requests that are not
    // this read's (another reader's on a shared link, or an old one), a notice,
    // then this read's checkpoint and end of results.
    for route in &mut e.routes {
        for (at, other) in [(1, 7), (2, 8)] {
            let other = SubscriptionId::from_random([other; 16]);
            let frame = serde_json::to_vec(&json!(["EOSE", other.as_str()])).unwrap();
            route.link.incoming.insert(at, LinkStep::Message(frame));
        }
        let notice = serde_json::to_vec(&json!(["NOTICE", "noise"])).unwrap();
        route.link.incoming.insert(3, LinkStep::Message(notice));
        assert_eq!(route.link.incoming.len(), 6);
    }
    let now = u64::from(f.state.timestamp);
    // A step takes one such frame from each relay, as a step always did: the
    // first behind the write notice, the second alone. Neither reaches the
    // notice or the checkpoint.
    for left in [4, 3] {
        assert!(matches!(
            e.step_owned(&mut ledger, &f.publisher, now, &mut entropy)
                .unwrap(),
            Turn::Progress(Progress::Waiting)
        ));
        for route in &e.routes {
            assert_eq!(route.link.incoming.len(), left);
        }
    }
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
}

#[test]
fn tally_exchange_one_step_stops_at_an_authentication_challenge() {
    let f = Fixture::new();
    let links = f.links(true, Fault::Auth);
    let sent = links[1].sent.clone();
    let (_root, mut ledger, mut e, mut entropy) = begun(&f, links);
    // Relay 1 answers its first request with its write notice, a challenge and
    // a stale end of results. Put a notice right behind the challenge. Relay
    // 0's reply is held back for this step.
    let notice = serde_json::to_vec(&json!(["NOTICE", "behind the challenge"])).unwrap();
    e.routes[1]
        .link
        .incoming
        .insert(2, LinkStep::Message(notice));
    assert_eq!(e.routes[1].link.incoming.len(), 4);
    let held = std::mem::take(&mut e.routes[0].link.incoming);
    let now = u64::from(f.state.timestamp);
    assert!(matches!(
        e.step_owned(&mut ledger, &f.publisher, now, &mut entropy)
            .unwrap(),
        Turn::Progress(Progress::Waiting)
    ));
    let count = |kind: &str| sent.lock().unwrap().iter().filter(|v| v[0] == kind).count();
    // The challenge changed the route, so the step stopped there: one proof
    // sent, no new request yet, and the notice, the stale end of results, the
    // proof's write notice and its OK all still queued.
    assert_eq!(count("AUTH"), 1);
    assert_eq!(count("REQ"), 1);
    assert_eq!(e.routes[1].link.incoming.len(), 4);
    e.routes[0].link.incoming = held;
    assert_eq!(
        f.drive(&mut e, &mut ledger, Progress::Recovered, &mut entropy),
        Ok(true)
    );
    assert_eq!(count("AUTH"), 1);
    assert_eq!(count("REQ"), 2);
}
