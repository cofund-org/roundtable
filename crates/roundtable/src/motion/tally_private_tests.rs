//! Actual durable gate, real backends, and standard relay message exchange.
#[path = "tally_private_retirement_tests.rs"]
mod local_retirement;
#[cfg(any(test, feature = "test-support"))]
#[path = "tally_nonce_resource_tests.rs"]
mod nonce_resource_tests;

use super::tally_supply_tests::{chain_view, MessageSigner, SequenceEntropy};
use super::*;
use crate::{
    crypto::stream::{Plane, StreamKey},
    envelope::tally,
    motion::{tally_checkpoint::Checkpoint, tally_policy::Policy},
    socket::{
        event,
        hub::Authority,
        seams::{Deadline, LinkError, LinkStep, ObservationAuthority, RelayLink, StreamSigner},
    },
    store::{nonce_domain, orderings::Ledger},
    table::{
        member::OsEntropy,
        nonce_marker::MemoryMarker,
        seams::StoreLayout,
        tally_exchange::{Config, Exchange, Mode, Progress, Writer},
        tally_signing::{self, Request, Signer},
        tally_supply::{CreationFacts, Owner, Supplier},
    },
};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::VecDeque,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
struct Relay {
    url: String,
    head: Arc<Mutex<Option<Vec<u8>>>>,
}
struct Link {
    relay: Relay,
    authority: Authority,
    input: VecDeque<Vec<u8>>,
    omit_readback: bool,
    publications: usize,
}
impl Relay {
    fn link(&self) -> Link {
        Link {
            relay: self.clone(),
            authority: Authority::adopted(),
            input: VecDeque::new(),
            omit_readback: false,
            publications: 0,
        }
    }
}
impl Link {
    fn push(&mut self, v: Value) {
        self.input.push_back(serde_json::to_vec(&v).unwrap());
    }
}
impl RelayLink for Link {
    fn authentication_url(&self) -> Option<&str> {
        Some(&self.relay.url)
    }
    fn observation_authority(&self) -> Option<Arc<dyn ObservationAuthority>> {
        Some(Arc::new(self.authority.clone()))
    }
    fn send(&mut self, bytes: &[u8], _: Deadline) -> Result<(), LinkError> {
        let v: Value = serde_json::from_slice(bytes).unwrap();
        match v[0].as_str().unwrap() {
            "REQ" => {
                assert_eq!(v[2]["limit"], 1);
                assert!(v[2].get("#c").is_some() && v[2].get("ids").is_none());
                let head = self.relay.head.lock().unwrap().clone();
                if !(self.omit_readback && self.publications > 0) {
                    if let Some(head) = head {
                        self.push(json!([
                            "EVENT",
                            v[1],
                            serde_json::from_slice::<Value>(&head).unwrap()
                        ]));
                    }
                }
                self.push(json!(["EOSE", v[1]]));
            }
            "EVENT" => {
                self.publications += 1;
                *self.relay.head.lock().unwrap() = Some(serde_json::to_vec(&v[1]).unwrap());
                self.push(json!(["OK", v[1]["id"], true, ""]));
            }
            "CLOSE" => {}
            _ => panic!("unexpected relay control"),
        }
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        Ok(self
            .input
            .pop_front()
            .map_or(LinkStep::Quiet, LinkStep::Message))
    }
}
impl Drop for Link {
    fn drop(&mut self) {
        self.authority.revoke();
    }
}

// Keep historical fixture bytes by default. Opt-in timing visits use the same
// native entropy adapter as production so repeated runs get fresh nonce domains.
struct FixtureSupplyEntropy {
    fresh: bool,
    deterministic: SequenceEntropy,
}
impl Entropy for FixtureSupplyEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        if self.fresh {
            OsEntropy.fill(bytes)
        } else {
            self.deterministic.fill(bytes)
        }
    }
}

struct Fixture {
    rig: Rig,
    checked: Checked,
    layout: StoreLayout,
    ledger: RefCell<Ledger>,
    marker: MemoryMarker,
    owner: Owner,
    policy: Policy,
    stream: StreamKey,
    publisher: MessageSigner,
    relays: Vec<Relay>,
}
impl Fixture {
    fn new(scheme: Scheme, n: u8, t: u8, inputs: u8) -> Self {
        Self::new_with_fresh_supply(scheme, n, t, inputs, false)
    }
    fn new_with_fresh_supply(scheme: Scheme, n: u8, t: u8, inputs: u8, fresh: bool) -> Self {
        let (mut rig, _, layout, mut ledger, marker) =
            durable_rig_shape(scheme, "tally-private", true, n, t, inputs);
        let (policy, mut offers) = super::tally_manifest_tests::preprocessing(&mut rig);
        rig.nonces.retain(|(seat, _, _), _| *seat != 1);
        let owner = Owner::new(&mut SequenceEntropy(40)).unwrap();
        let source = factory(&rig, 1);
        let mut created = Vec::new();
        let mut own = Vec::new();
        for (i, offer) in offers
            .iter_mut()
            .enumerate()
            .filter(|(_, o)| o.header.owner == 1)
        {
            let token = owner
                .create(
                    &mut ledger,
                    &marker,
                    &Supplier {
                        policy: &policy,
                        owner: 1,
                        seal: &rig.owners[1],
                        preprocessor: &source,
                    },
                    CreationFacts {
                        proposer: 0,
                        count: offer.header.count,
                        anchor: 1_700_000_000,
                        view: chain_view(100, &[]),
                    },
                    &mut FixtureSupplyEntropy {
                        fresh,
                        deterministic: SequenceEntropy(i as u8 + 50),
                    },
                )
                .unwrap();
            *offer = token.offer().clone();
            own.push(i);
            created.push(token);
        }
        let stream = StreamKey::derive(Plane::Table, &[24; 32], &policy.wallet).unwrap();
        let publisher = MessageSigner(scalar(2001));
        let relays = policy
            .relays
            .iter()
            .map(|url| Relay {
                url: url.clone(),
                head: Arc::new(Mutex::new(None)),
            })
            .collect::<Vec<_>>();
        let mut writer = Writer::for_owner(&owner).unwrap();
        let mut entropy = SequenceEntropy(80);
        let mut exchange = writer
            .begin(
                Config {
                    policy: &policy,
                    stream: &stream,
                    owner: 1,
                    window: event::Window {
                        table_created: 1,
                        backdate_margin: 0,
                        now: 1_700_000_100,
                    },
                    mode: Mode::FreshSupply,
                },
                &ledger,
                relays.iter().map(Relay::link).collect(),
                &mut entropy,
            )
            .unwrap();
        drive(
            &mut exchange,
            &mut ledger,
            &publisher,
            &mut entropy,
            Progress::Recovered,
        )
        .unwrap();
        let refs = created.iter().collect::<Vec<_>>();
        let c = owner
            .next_checkpoint_attempt(
                &ledger,
                &policy,
                1,
                &refs,
                1_700_000_000,
                exchange.attempt(),
            )
            .unwrap();
        exchange
            .publish(&mut ledger, original(&rig, &policy, &c))
            .unwrap();
        drive(
            &mut exchange,
            &mut ledger,
            &publisher,
            &mut entropy,
            Progress::Confirmed,
        )
        .unwrap();
        let proof = exchange.finish(&mut ledger).unwrap();
        for (i, token) in own.into_iter().zip(created) {
            offers[i] = owner
                .activate_confirmed(&mut ledger, &marker, token, &proof)
                .unwrap();
        }
        drop(proof);
        let prepared = rig
            .context
            .prepare_tally_proposal(
                rig.proposal.clone(),
                offers,
                rig.layout.clone(),
                &policy,
                &chain_view(100, &[100]),
            )
            .unwrap();
        let checked = rig
            .context
            .produce(&prepared, rig.keys.secret(0), &mut FixedEntropy(7))
            .unwrap();
        ledger.musig2_chain_checked(checked.manifest.proposal.txid().unwrap(), true);
        Self {
            rig,
            checked,
            layout,
            ledger: RefCell::new(ledger),
            marker,
            owner,
            policy,
            stream,
            publisher,
            relays,
        }
    }
    fn begin<'a>(
        &'a self,
        writer: &'a mut Writer,
        entropy: &mut SequenceEntropy,
    ) -> Exchange<Link> {
        writer
            .begin(
                Config {
                    policy: &self.policy,
                    stream: &self.stream,
                    owner: 1,
                    window: event::Window {
                        table_created: 1,
                        backdate_margin: 0,
                        now: 1_700_000_100,
                    },
                    mode: Mode::ExistingResources,
                },
                &self.ledger.borrow(),
                self.relays.iter().map(Relay::link).collect(),
                entropy,
            )
            .unwrap()
    }
    fn domain(&self) -> nonce_domain::Secret {
        self.ledger
            .borrow()
            .nonce_domain(
                &nonce_domain::Scope::from_policy(&self.policy, 1).unwrap(),
                &self.rig.owners[1],
            )
            .unwrap()
            .unwrap()
    }
    fn reserve(&self, e: &Exchange<Link>) -> Result<tally_signing::Reserved, tally_signing::Error> {
        self.ledger
            .borrow()
            .musig2_chain_checked(self.checked.manifest.proposal.txid().unwrap(), true);
        let domain = self.domain();
        tally_signing::reserve(
            &mut self.ledger.borrow_mut(),
            &self.marker,
            e,
            Request {
                checked: &self.checked,
                groups: &own_groups(&self.checked, 1),
                evidence: b"authenticated fixture manifest",
                view: &chain_view(100, &[100]),
            },
            Signer {
                source: &factory(&self.rig, 1),
                domain: &domain,
            },
        )
    }
}
fn original(rig: &Rig, p: &Policy, c: &Checkpoint) -> tally::Original {
    let stream = StreamKey::derive(Plane::Table, &[24; 32], &p.wallet).unwrap();
    let publisher = MessageSigner(scalar(2001));
    let event = tally::build_original(
        &stream,
        p,
        1,
        &MessageSigner(rig.owners[1]),
        &publisher,
        c,
        &mut SequenceEntropy(70),
    )
    .unwrap();
    tally::open_original(
        &event.event,
        &stream,
        p,
        1,
        publisher.public(),
        event::Window {
            table_created: 1,
            backdate_margin: 0,
            now: 1_700_000_100,
        },
    )
    .unwrap()
}
fn drive(
    e: &mut Exchange<Link>,
    ledger: &mut Ledger,
    publisher: &MessageSigner,
    entropy: &mut SequenceEntropy,
    target: Progress,
) -> Result<(), crate::table::tally_exchange::Error> {
    for _ in 0..16 {
        if e.step(ledger, publisher, 1_700_000_000, entropy)? == target {
            return Ok(());
        }
    }
    panic!("exchange made no bounded progress")
}

#[test]
fn tally_private_durable_reads_do_not_freeze_chain_or_hide_lifecycle_changes() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        let f = Fixture::new(scheme, n, t, 1);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let txid = f.checked.manifest.proposal.txid().unwrap();
        let id = f
            .checked
            .plan(1, &own_groups(&f.checked, 1))
            .unwrap()
            .id()
            .unwrap();
        let read = f.ledger.borrow().signing_read(&txid).unwrap();
        let act = f.ledger.borrow().fixed_act(id).unwrap();
        assert_eq!(
            read.current(&f.ledger.borrow()).unwrap().check(&act),
            Ok(())
        );
        // A still-current durable read cannot preserve expired/revoked chain
        // evidence. The production entry path must consult live freshness.
        f.ledger.borrow().musig2_chain_checked(txid, false);
        assert!(read.current(&f.ledger.borrow()).is_ok());
        let capture = private_entry_observer::Capture::start();
        assert!(matches!(
            private.prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100])
            ),
            Err(tally_signing::Error::Authority(
                crate::table::fixed_signing::Error::Chain
            ))
        ));
        assert!(capture.entries().is_empty());
        f.ledger.borrow().musig2_chain_checked(txid, true);
        let entered = private
            .enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap();
        let read = f.ledger.borrow().signing_read(&txid).unwrap();
        f.ledger.borrow_mut().stop_payment_work(&txid).unwrap();
        assert!(read.current(&f.ledger.borrow()).is_err());
        let domain = f.domain();
        let source = factory(&f.rig, 1);
        assert!(private
            .compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain
                },
                &chain_view(100, &[100]),
                entered,
            )
            .is_err());
        assert!(
            capture.entries().is_empty(),
            "a late lifecycle stop must prevent scalar entry"
        );
    }
}

#[test]
fn tally_private_gate_signs_each_real_component_once_and_reopens_public_output() {
    let profiles = vec![(Scheme::Musig2, 2, 2, 2), (Scheme::Musig2, 20, 20, 32), (Scheme::Frost, 3, 2, 2), (Scheme::Frost, 5, 3, 32)];
    for (scheme, n, t, inputs) in profiles {
        let mut f = Fixture::new(scheme, n, t, inputs);
        let capture = private_entry_observer::Capture::start();
        let saved = {
            let mut writer = Writer::for_owner(&f.owner).unwrap();
            let mut entropy = SequenceEntropy(110);
            let mut e = f.begin(&mut writer, &mut entropy);
            drive(
                &mut e,
                &mut f.ledger.borrow_mut(),
                &f.publisher,
                &mut entropy,
                Progress::Recovered,
            )
            .unwrap();
            let reserved = f.reserve(&e).unwrap();
            assert!(capture.entries().is_empty());
            let cp = reserved
                .checkpoint(&f.ledger.borrow(), &f.owner, 1_700_000_001)
                .unwrap();
            e.publish(&mut f.ledger.borrow_mut(), original(&f.rig, &f.policy, &cp))
                .unwrap();
            assert!(capture.entries().is_empty());
            drive(
                &mut e,
                &mut f.ledger.borrow_mut(),
                &f.publisher,
                &mut entropy,
                Progress::Confirmed,
            )
            .unwrap();
            let proof = e.finish(&mut f.ledger.borrow_mut()).unwrap();
            let mut private = reserved.confirm(&mut f.ledger.borrow_mut(), proof).unwrap();
            let domain = f.domain();
            let source = factory(&f.rig, 1);
            loop {
                f.ledger
                    .borrow()
                    .musig2_chain_checked(f.checked.manifest.proposal.txid().unwrap(), true);
                let next = private
                    .step(
                        &mut f.ledger.borrow_mut(),
                        &f.checked,
                        Signer {
                            source: &source,
                            domain: &domain,
                        },
                        &chain_view(100, &[100]),
                    )
                    .unwrap();
                if let Some(act) = next {
                    assert!(private
                        .step(
                            &mut f.ledger.borrow_mut(),
                            &f.checked,
                            Signer {
                                source: &source,
                                domain: &domain
                            },
                            &chain_view(100, &[100])
                        )
                        .is_err());
                    break act;
                }
            }
        };
        let expected = own_groups(&f.checked, 1).len() * inputs as usize;
        let entries = capture.entries();
        assert_eq!(entries.len(), expected);
        assert_eq!(
            entries
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            expected
        );
        assert!(entries.iter().all(|(seat, _)| *seat == 1));
        let body = f
            .ledger
            .borrow()
            .fixed_read(saved.result.as_ref().unwrap())
            .unwrap();
        let own = Approval::decode(&body).unwrap();
        let mut approvals = vec![f.checked.verify_approval(own, 1).unwrap()];
        drop(capture);
        for seat in 2..n {
            let a = approve(&mut f.rig, &f.checked, seat);
            approvals.push(f.checked.verify_approval(a, seat).unwrap());
        }
        verify_final(
            &f.rig.context,
            &f.checked.aggregate(&approvals).unwrap().unwrap(),
        );
        assert!(f.ledger.borrow_mut().checkpoint_journal_for_test().unwrap());
        let domain_digest = f
            .ledger
            .borrow()
            .fixed_test_journal()
            .nonce_domains
            .domains
            .values()
            .next()
            .unwrap()
            .sealed
            .digest;
        let Fixture {
            rig,
            checked,
            layout,
            ledger,
            marker: _,
            owner,
            policy,
            stream: _,
            publisher: _,
            relays: _,
        } = f;
        drop(owner);
        drop(ledger.into_inner());
        std::fs::remove_file(
            layout
                .signing
                .join("objects")
                .join(event::lower_hex(&domain_digest)),
        )
        .unwrap();
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let capture = private_entry_observer::Capture::start();
        assert!(ledger
            .nonce_domain(
                &nonce_domain::Scope::from_policy(&policy, 1).unwrap(),
                &rig.owners[1]
            )
            .is_err());
        let replay =
            tally_signing::recover_complete(&mut ledger, &checked, 1, &own_groups(&checked, 1))
                .unwrap()
                .unwrap();
        assert_eq!(
            ledger.fixed_read(replay.result.as_ref().unwrap()).unwrap(),
            body
        );
        assert!(capture.entries().is_empty());
        drop(rig);
    }
}

#[test]
fn tally_private_gate_rejects_a_missing_readback_without_backend_entry() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let capture = private_entry_observer::Capture::start();
    let mut writer = Writer::for_owner(&f.owner).unwrap();
    let mut entropy = SequenceEntropy(110);
    let mut links = f.relays.iter().map(Relay::link).collect::<Vec<_>>();
    links[1].omit_readback = true;
    let mut e = writer
        .begin(
            Config {
                policy: &f.policy,
                stream: &f.stream,
                owner: 1,
                window: event::Window {
                    table_created: 1,
                    backdate_margin: 0,
                    now: 1_700_000_100,
                },
                mode: Mode::ExistingResources,
            },
            &f.ledger.borrow(),
            links,
            &mut entropy,
        )
        .unwrap();
    drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Recovered,
    )
    .unwrap();
    let reserved = f.reserve(&e).unwrap();
    let cp = reserved
        .checkpoint(&f.ledger.borrow(), &f.owner, 1_700_000_001)
        .unwrap();
    e.publish(&mut f.ledger.borrow_mut(), original(&f.rig, &f.policy, &cp))
        .unwrap();
    assert!(drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Confirmed
    )
    .is_err());
    assert!(e.finish(&mut f.ledger.borrow_mut()).is_err());
    assert!(capture.entries().is_empty());
    let act = f
        .ledger
        .borrow()
        .fixed_act(
            f.checked
                .plan(1, &own_groups(&f.checked, 1))
                .unwrap()
                .id()
                .unwrap(),
        )
        .unwrap();
    let state = act.tally.unwrap();
    assert_eq!(state.entered, 0);
    assert!(state.saved.is_empty() && state.confirmed.is_none());
}

#[test]
fn tally_private_gate_owner_close_revokes_confirmed_but_unused_authority() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let capture = private_entry_observer::Capture::start();
    let mut writer = Writer::for_owner(&f.owner).unwrap();
    let mut entropy = SequenceEntropy(110);
    let mut e = f.begin(&mut writer, &mut entropy);
    drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Recovered,
    )
    .unwrap();
    let reserved = f.reserve(&e).unwrap();
    let cp = reserved
        .checkpoint(&f.ledger.borrow(), &f.owner, 1_700_000_001)
        .unwrap();
    e.publish(&mut f.ledger.borrow_mut(), original(&f.rig, &f.policy, &cp))
        .unwrap();
    drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Confirmed,
    )
    .unwrap();
    let proof = e.finish(&mut f.ledger.borrow_mut()).unwrap();
    let mut private = reserved.confirm(&mut f.ledger.borrow_mut(), proof).unwrap();
    let domain = f.domain();
    f.owner.close();
    assert!(private
        .step(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            Signer {
                source: &factory(&f.rig, 1),
                domain: &domain
            },
            &chain_view(100, &[100])
        )
        .is_err());
    assert!(capture.entries().is_empty());
}

impl Fixture {
    fn confirmed_reservation(
        &self,
    ) -> Result<
        (
            Writer,
            tally_signing::Reserved,
            crate::table::tally_exchange::Confirmation<Link>,
        ),
        tally_signing::Error,
    > {
        let mut writer = Writer::for_owner(&self.owner).unwrap();
        let mut entropy = SequenceEntropy(110);
        let mut e = self.begin(&mut writer, &mut entropy);
        drive(
            &mut e,
            &mut self.ledger.borrow_mut(),
            &self.publisher,
            &mut entropy,
            Progress::Recovered,
        )
        .unwrap();
        let reserved = self.reserve(&e)?;
        let cp = reserved.checkpoint(&self.ledger.borrow(), &self.owner, 1_700_000_001)?;
        e.publish(
            &mut self.ledger.borrow_mut(),
            original(&self.rig, &self.policy, &cp),
        )
        .unwrap();
        drive(
            &mut e,
            &mut self.ledger.borrow_mut(),
            &self.publisher,
            &mut entropy,
            Progress::Confirmed,
        )
        .unwrap();
        let proof = e.finish(&mut self.ledger.borrow_mut()).unwrap();
        Ok((writer, reserved, proof))
    }

    fn confirmed_private(
        &self,
    ) -> Result<(Writer, tally_signing::Private<Link>), tally_signing::Error> {
        let (writer, reserved, proof) = self.confirmed_reservation()?;
        let private = reserved.confirm(&mut self.ledger.borrow_mut(), proof)?;
        Ok((writer, private))
    }

    fn sign_components(
        &self,
        limit: usize,
    ) -> Result<Option<crate::store::fixed_acts::Act>, tally_signing::Error> {
        self.sign_components_with_snapshot(limit, None)
    }
    fn sign_components_with_snapshot(
        &self,
        limit: usize,
        snapshot: Option<&std::path::Path>,
    ) -> Result<Option<crate::store::fixed_acts::Act>, tally_signing::Error> {
        let (_writer, mut private) = self.confirmed_private()?;
        let domain = self.domain();
        let source = factory(&self.rig, 1);
        for ordinal in 0..limit {
            self.ledger
                .borrow()
                .musig2_chain_checked(self.checked.manifest.proposal.txid().unwrap(), true);
            let result = private.step(
                &mut self.ledger.borrow_mut(),
                &self.checked,
                Signer {
                    source: &source,
                    domain: &domain,
                },
                &chain_view(100, &[100]),
            )?;
            if ordinal == 0 {
                if let Some(snapshot) = snapshot {
                    assert!(self
                        .ledger
                        .borrow_mut()
                        .checkpoint_journal_for_test()
                        .unwrap());
                    self.ledger
                        .borrow()
                        .connection()
                        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
                        .unwrap();
                    copy_tree(self.layout.database.parent().unwrap(), snapshot);
                }
            }
            if result.is_some() {
                return Ok(result);
            }
        }
        Ok(None)
    }
}

#[test]
fn tally_private_pending_storage_never_exposes_entry_early_and_save_survives_signer_drop() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        let f = Fixture::new(scheme, n, t, 1);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let domain = f.domain();
        let source = factory(&f.rig, 1);
        let capture = private_entry_observer::Capture::start();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let pending = private
            .prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap();
        assert!(capture.entries().is_empty());
        assert!(f.ledger.borrow().ensure_usable().is_err());
        // Even the same live operation cannot prepare another entry while its
        // exact original write is owned by a worker.
        assert!(private
            .prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100])
            )
            .is_err());
        let mut flight = pending.dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        for _ in 0..100 {
            assert!(flight.poll().is_pending());
        }
        assert!(capture.entries().is_empty());
        release.send(()).unwrap();
        let (written, lane) = complete_worker(|| flight.poll());
        // fsync alone is not a capability: adoption still needs its receipt.
        assert!(capture.entries().is_empty());
        assert!(f.ledger.borrow().ensure_usable().is_err());
        let entered = private
            .complete_enter(&mut f.ledger.borrow_mut(), written)
            .unwrap();
        let computed = private
            .compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain,
                },
                &chain_view(100, &[100]),
                entered,
            )
            .unwrap();
        assert_eq!(capture.entries().len(), 1);
        f.owner.close();
        let pending = private
            .prepare_save(&mut f.ledger.borrow_mut(), computed)
            .unwrap();
        let mut flight = pending.dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        drop(private);
        for _ in 0..100 {
            assert!(flight.poll().is_pending());
        }
        release.send(()).unwrap();
        let (written, _lane) = complete_worker(|| flight.poll());
        assert!(f.ledger.borrow().ensure_usable().is_err());
        let saved = written
            .complete(&mut f.ledger.borrow_mut())
            .unwrap_or_else(|incomplete| panic!("save failed: {:?}", incomplete.error));
        saved
            .recover(&mut f.ledger.borrow_mut(), &f.checked)
            .unwrap();
        let id = f
            .checked
            .plan(1, &own_groups(&f.checked, 1))
            .unwrap()
            .id()
            .unwrap();
        assert_eq!(
            f.ledger
                .borrow()
                .fixed_act(id)
                .unwrap()
                .tally
                .unwrap()
                .saved
                .len(),
            1
        );
        assert_eq!(capture.entries().len(), 1);
    }
}

fn complete_worker<T>(
    mut poll: impl FnMut() -> std::task::Poll<Result<T, tally_signing::Error>>,
) -> T {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        assert!(
            std::time::Instant::now() < until,
            "native journal completion did not arrive"
        );
        match poll() {
            std::task::Poll::Ready(result) => return result.unwrap(),
            std::task::Poll::Pending => std::thread::sleep(std::time::Duration::from_millis(1)),
        }
    }
}

#[test]
fn tally_entering_completion_outlives_private_without_granting_another_entry() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        let f = Fixture::new(scheme, n, t, 1);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let capture = private_entry_observer::Capture::start();
        let mut flight = private
            .prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap()
            .dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        f.owner.close();
        drop(private);
        release.send(()).unwrap();
        let (written, _lane) = complete_worker(|| flight.poll());
        drop(written.complete(&mut f.ledger.borrow_mut()).unwrap());
        assert!(capture.entries().is_empty());
        assert!(f.ledger.borrow().ensure_usable().is_ok());
        let groups = own_groups(&f.checked, 1);
        let id = f.checked.plan(1, &groups).unwrap().id().unwrap();
        let state = f.ledger.borrow().fixed_act(id).unwrap().tally.unwrap();
        assert_eq!(state.entered, 1);
        assert!(state.saved.is_empty());
        assert!(tally_signing::recover_complete(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            1,
            &groups
        )
        .unwrap()
        .is_none());
    }
}

#[test]
fn tally_failed_native_save_worker_retains_public_output_without_private_reentry() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        let f = Fixture::new(scheme, n, t, 1);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let domain = f.domain();
        let source = factory(&f.rig, 1);
        let capture = private_entry_observer::Capture::start();
        let (lane, observed, release) =
            crate::store::orderings::journal_worker::Reservation::gated();
        let mut entering = private
            .prepare_enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap()
            .dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        release.send(()).unwrap();
        let (written, lane) = complete_worker(|| entering.poll());
        let entered = private
            .complete_enter(&mut f.ledger.borrow_mut(), written)
            .unwrap();
        let computed = private
            .compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain,
                },
                &chain_view(100, &[100]),
                entered,
            )
            .unwrap();
        assert_eq!(capture.entries().len(), 1);
        let mut saving = private
            .prepare_save(&mut f.ledger.borrow_mut(), computed)
            .unwrap()
            .dispatch(lane);
        observed
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        f.owner.close();
        drop(private);
        // Fault injection: disconnect the write gate. The native worker panics
        // before Saved I/O; only it owns the append, never the public result.
        drop(release);
        let (written, _lane) = complete_worker(|| saving.poll());
        let incomplete = match written.complete(&mut f.ledger.borrow_mut()) {
            Err(incomplete) => incomplete,
            Ok(_) => panic!("failed worker unexpectedly completed Saved"),
        };
        assert_eq!(
            f.ledger.borrow().ensure_usable(),
            Err(crate::store::orderings::LedgerError::ReopenRequired)
        );
        let f = f.reopen(None, None);
        let groups = own_groups(&f.checked, 1);
        let id = f.checked.plan(1, &groups).unwrap().id().unwrap();
        assert!(f
            .ledger
            .borrow()
            .fixed_act(id)
            .unwrap()
            .tally
            .unwrap()
            .saved
            .is_empty());
        assert!(incomplete
            .public
            .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
            .unwrap()
            .is_some());
        assert!(incomplete
            .public
            .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
            .unwrap()
            .is_some());
        assert_eq!(
            f.ledger
                .borrow()
                .fixed_act(id)
                .unwrap()
                .tally
                .unwrap()
                .saved
                .len(),
            1
        );
        assert_eq!(capture.entries().len(), 1);
    }
}

#[test]
fn tally_private_failed_save_reconciles_exact_public_bytes_after_reopen_without_reentry() {
    for after_write in [false, true] {
        let other = Fixture::new(Scheme::Musig2, 2, 2, 1);
        let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
        let (_writer, mut private) = f.confirmed_private().unwrap();
        let domain = f.domain();
        let source = factory(&f.rig, 1);
        let capture = private_entry_observer::Capture::start();
        let entered = private
            .enter(
                &mut f.ledger.borrow_mut(),
                &f.checked,
                &chain_view(100, &[100]),
            )
            .unwrap();
        let computed = private
            .compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain,
                },
                &chain_view(100, &[100]),
                entered,
            )
            .unwrap();
        assert_eq!(capture.entries().len(), 1);
        f.owner.close();
        let pending = private
            .prepare_save(&mut f.ledger.borrow_mut(), computed)
            .unwrap();
        let withheld = f.layout.log.with_extension("withheld");
        if !after_write {
            std::fs::rename(&f.layout.log, &withheld).unwrap();
        }
        let written = std::thread::spawn(move || pending.write()).join().unwrap();
        if after_write {
            // Durable write, but adoption is no longer allowed. Reopen must
            // find the exact result rather than append a duplicate component.
            f.ledger.borrow().require_reopen();
        } else {
            std::fs::rename(&withheld, &f.layout.log).unwrap();
        }
        assert!(private
            .complete_save(&mut f.ledger.borrow_mut(), &f.checked, written)
            .is_err());
        let public = private.take_public_completion().unwrap();
        drop(private);
        assert!(public
            .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
            .is_err());
        drop(f.ledger.replace(other.ledger.into_inner()));
        assert!(public
            .reconcile(&mut f.ledger.borrow_mut(), &f.checked)
            .is_err());
        let mut reopened = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
        let id = f
            .checked
            .plan(1, &own_groups(&f.checked, 1))
            .unwrap()
            .id()
            .unwrap();
        assert_eq!(
            reopened.fixed_act(id).unwrap().tally.unwrap().saved.len(),
            usize::from(after_write)
        );
        assert!(public
            .reconcile(&mut reopened, &f.checked)
            .unwrap()
            .is_some());
        assert_eq!(
            reopened.fixed_act(id).unwrap().tally.unwrap().saved.len(),
            1
        );
        // Public recovery is idempotent; there is no surviving Private to
        // reenter, and repeated lookup cannot append another saved component.
        assert!(public
            .reconcile(&mut reopened, &f.checked)
            .unwrap()
            .is_some());
        assert_eq!(
            reopened.fixed_act(id).unwrap().tally.unwrap().saved.len(),
            1
        );
        assert_eq!(capture.entries().len(), 1);
    }
}

#[test]
fn tally_private_continuations_recheck_after_entry_and_save_after_revocation() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (3, 2)
        };
        for revoke_before_compute in [true, false] {
            let f = Fixture::new(scheme, n, t, 1);
            let (_writer, mut private) = f.confirmed_private().unwrap();
            let domain = f.domain();
            let source = factory(&f.rig, 1);
            let view = chain_view(100, &[100]);
            let capture = private_entry_observer::Capture::start();
            let entered = private
                .enter(&mut f.ledger.borrow_mut(), &f.checked, &view)
                .unwrap();
            if revoke_before_compute {
                f.owner.close();
            }
            let computed = private.compute(
                &f.ledger.borrow(),
                &f.checked,
                Signer {
                    source: &source,
                    domain: &domain,
                },
                &view,
                entered,
            );
            if revoke_before_compute {
                assert!(computed.is_err());
                assert!(capture.entries().is_empty());
            } else {
                let computed = computed.unwrap();
                assert_eq!(capture.entries().len(), 1);
                f.owner.close();
                // This phase has public bytes only. Revocation cannot turn a
                // completed private call into an excuse to discard its save.
                private
                    .save(&mut f.ledger.borrow_mut(), &f.checked, computed)
                    .unwrap();
            }
            let id = f
                .checked
                .plan(1, &own_groups(&f.checked, 1))
                .unwrap()
                .id()
                .unwrap();
            let state = f.ledger.borrow().fixed_act(id).unwrap().tally.unwrap();
            assert_eq!(state.entered, 1);
            assert_eq!(state.saved.len(), usize::from(!revoke_before_compute));
            assert!(private
                .step(
                    &mut f.ledger.borrow_mut(),
                    &f.checked,
                    Signer {
                        source: &source,
                        domain: &domain
                    },
                    &view
                )
                .is_err());
            assert_eq!(capture.entries().len(), usize::from(!revoke_before_compute));
        }
    }
}

#[test]
fn tally_private_entered_receipt_cannot_cross_a_reopened_history() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 1);
    let (_writer, mut private) = f.confirmed_private().unwrap();
    let domain = f.domain();
    let view = chain_view(100, &[100]);
    let entered = private
        .enter(&mut f.ledger.borrow_mut(), &f.checked, &view)
        .unwrap();
    let history = f.ledger.borrow().history_identity();
    // Replace the fixture's ledger without dropping its still-live owner or
    // relay proof. Only the native store incarnation changes.
    let other = Fixture::new(Scheme::Musig2, 2, 2, 1);
    drop(f.ledger.replace(other.ledger.into_inner()));
    let reopened = Ledger::open(&f.layout, &mut OsEntropy).unwrap();
    assert_eq!(reopened.history_identity(), history);
    let capture = private_entry_observer::Capture::start();
    assert!(matches!(
        private.compute(
            &reopened,
            &f.checked,
            Signer {
                source: &factory(&f.rig, 1),
                domain: &domain
            },
            &chain_view(100, &[100]),
            entered
        ),
        Err(tally_signing::Error::Closed)
    ));
    assert!(capture.entries().is_empty());
    let id = f
        .checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap();
    let state = reopened.fixed_act(id).unwrap().tally.unwrap();
    assert_eq!(state.entered, 1);
    assert!(state.saved.is_empty());
}

#[test]
fn tally_private_incomplete_vector_never_resumes_from_saved_state() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        let (n, t) = if scheme == Scheme::Musig2 {
            (2, 2)
        } else {
            (5, 3)
        };
        let f = Fixture::new(scheme, n, t, 2);
        let capture = private_entry_observer::Capture::start();
        assert!(f.sign_components(1).unwrap().is_none());
        assert_eq!(capture.entries().len(), 1);
        assert!(tally_signing::recover_complete(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            1,
            &own_groups(&f.checked, 1)
        )
        .unwrap()
        .is_none());
        assert!(matches!(
            f.sign_components(100),
            Err(tally_signing::Error::Consumed)
        ));
        assert_eq!(capture.entries().len(), 1);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "tally_private_crash_tests.rs"]
mod crash_tests;

fn copy_tree(source: &std::path::Path, target: &std::path::Path) {
    std::fs::create_dir_all(target).unwrap();
    std::fs::set_permissions(target, std::fs::metadata(source).unwrap().permissions()).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let to = target.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}
impl Fixture {
    fn reopen(self, restore: Option<&std::path::Path>, backup: Option<&std::path::Path>) -> Self {
        let Self {
            rig,
            checked,
            layout,
            ledger,
            marker,
            owner,
            policy,
            stream,
            publisher,
            relays,
        } = self;
        drop(owner);
        drop(ledger.into_inner());
        let root = layout.database.parent().unwrap();
        if let Some(backup) = backup {
            copy_tree(root, backup);
        }
        if let Some(restore) = restore {
            std::fs::remove_dir_all(root).unwrap();
            copy_tree(restore, root);
        }
        let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let owner = Owner::new(&mut SequenceEntropy(180)).unwrap();
        Self {
            rig,
            checked,
            layout,
            ledger: RefCell::new(ledger),
            marker,
            owner,
            policy,
            stream,
            publisher,
            relays,
        }
    }
}
#[test]
fn tally_private_surviving_witness_blocks_rollback_and_all_witness_loss_is_a_negative_control() {
    for scheme in [Scheme::Musig2, Scheme::Frost] {
        for survives in [true, false] {
            let (n, t) = if scheme == Scheme::Musig2 {
                (2, 2)
            } else {
                (3, 2)
            };
            let f = Fixture::new(scheme, n, t, 1);
            let backup = f
                .layout
                .database
                .parent()
                .unwrap()
                .with_extension("tally-prefix");
            let activation = f.relays[0].head.lock().unwrap().clone().unwrap();
            let marker_prefix = f
                .marker
                .keys()
                .into_iter()
                .map(|key| (key, f.marker.get(key)))
                .collect::<Vec<_>>();
            let mut f = f.reopen(None, Some(&backup));
            let capture = private_entry_observer::Capture::start();
            let first = f.sign_components(100).unwrap().unwrap();
            let first_manifest = first.plan.manifest;
            assert_eq!(capture.entries().len(), 1);
            f = f.reopen(Some(&backup), None);
            // Deliberately roll the host marker back too, so it cannot mask
            // whether the relay witness, rather than a local fence, saved us.
            for key in f.marker.keys() {
                f.marker.set(key, None);
            }
            for (key, value) in &marker_prefix {
                f.marker.set(*key, *value);
            }
            for (i, relay) in f.relays.iter().enumerate() {
                if !survives || i == 0 {
                    *relay.head.lock().unwrap() = Some(activation.clone());
                }
            }
            let offers = f
                .checked
                .manifest
                .offers
                .iter()
                .map(|o| match o {
                    sign_protocol::ManifestOffer::Tally(o) => o.clone(),
                    _ => panic!("Tally fixture"),
                })
                .collect();
            let prepared = f
                .rig
                .context
                .prepare_tally_proposal(
                    f.rig.proposal.clone(),
                    offers,
                    f.rig.layout.clone(),
                    &f.policy,
                    &chain_view(100, &[100]),
                )
                .unwrap();
            // A different proposer nonce makes a distinct signing transcript
            // while selecting the same already-used approver resource.
            f.checked = f
                .rig
                .context
                .produce(&prepared, f.rig.keys.secret(0), &mut FixedEntropy(99))
                .unwrap();
            assert_ne!(f.checked.id, first_manifest);
            let result = f.sign_components(100);
            let own = capture
                .entries()
                .into_iter()
                .filter(|(seat, _)| *seat == 1)
                .collect::<Vec<_>>();
            if survives {
                assert!(matches!(
                    result,
                    Err(tally_signing::Error::Binding) | Err(tally_signing::Error::Consumed)
                ));
                assert_eq!(own.len(), 1);
            } else {
                assert!(
                    result.unwrap().is_some(),
                    "deliberate violation of premise R remains an indistinguishable history"
                );
                assert_eq!(own.len(), 2);
                assert_eq!(
                    own[0], own[1],
                    "negative control must actually reuse the backend nonce"
                );
            }
            std::fs::remove_dir_all(backup).unwrap();
        }
    }
}

#[test]
fn tally_private_authenticated_public_recovery_replaces_a_partial_local_story_without_signing() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
    let backup = f
        .layout
        .database
        .parent()
        .unwrap()
        .with_extension("tally-partial");
    let saved = f
        .sign_components_with_snapshot(100, Some(&backup))
        .unwrap()
        .unwrap();
    let body = f
        .ledger
        .borrow()
        .fixed_read(saved.result.as_ref().unwrap())
        .unwrap();
    let payload = crate::envelope::payload::Payload::FixedSigning {
        wallet_id: f.policy.wallet,
        unsigned_txid: f.checked.manifest.proposal.txid().unwrap(),
        body: body.clone(),
    };
    let seal = crate::envelope::build::build_seal(
        &f.stream,
        &MessageSigner(f.rig.owners[1]),
        &payload,
        &f.policy.wallet,
        1_700_000_002,
        &mut SequenceEntropy(210),
    )
    .unwrap();
    let f = f.reopen(Some(&backup), None);
    let capture = private_entry_observer::Capture::start();
    let id = saved.plan.id().unwrap();
    assert_eq!(
        f.ledger
            .borrow()
            .fixed_act(id)
            .unwrap()
            .tally
            .as_ref()
            .unwrap()
            .saved
            .len(),
        1
    );
    let recovered = crate::table::fixed_signing::recover_approval(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        1,
        &f.stream,
        &seal,
    )
    .unwrap();
    assert!(recovered.tally_profile && recovered.tally.is_none());
    assert_eq!(
        f.ledger
            .borrow()
            .fixed_read(recovered.result.as_ref().unwrap())
            .unwrap(),
        body
    );
    assert!(f
        .ledger
        .borrow()
        .fixed_claims_stand(&recovered, id)
        .unwrap());
    assert!(f.sign_components(100).is_err());
    assert!(capture.entries().is_empty());
    assert!(f.ledger.borrow_mut().checkpoint_journal_for_test().unwrap());
    let f = f.reopen(None, None);
    assert!(tally_signing::recover_complete(
        &mut f.ledger.borrow_mut(),
        &f.checked,
        1,
        &own_groups(&f.checked, 1)
    )
    .unwrap()
    .is_some());
    assert!(capture.entries().is_empty());
    std::fs::remove_dir_all(backup).unwrap();
}

#[test]
fn tally_private_rechecks_height_between_components_and_closure_cannot_revive_it() {
    let f = Fixture::new(Scheme::Musig2, 2, 2, 2);
    let capture = private_entry_observer::Capture::start();
    let mut writer = Writer::for_owner(&f.owner).unwrap();
    let mut entropy = SequenceEntropy(110);
    let mut e = f.begin(&mut writer, &mut entropy);
    drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Recovered,
    )
    .unwrap();
    let reserved = f.reserve(&e).unwrap();
    let cp = reserved
        .checkpoint(&f.ledger.borrow(), &f.owner, 1_700_000_001)
        .unwrap();
    e.publish(&mut f.ledger.borrow_mut(), original(&f.rig, &f.policy, &cp))
        .unwrap();
    drive(
        &mut e,
        &mut f.ledger.borrow_mut(),
        &f.publisher,
        &mut entropy,
        Progress::Confirmed,
    )
    .unwrap();
    let proof = e.finish(&mut f.ledger.borrow_mut()).unwrap();
    let mut private = reserved.confirm(&mut f.ledger.borrow_mut(), proof).unwrap();
    let domain = f.domain();
    let source = factory(&f.rig, 1);
    assert!(private
        .step(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain
            },
            &chain_view(100, &[100])
        )
        .unwrap()
        .is_none());
    assert_eq!(capture.entries().len(), 1);
    let id = f
        .checked
        .plan(1, &own_groups(&f.checked, 1))
        .unwrap()
        .id()
        .unwrap();
    let before = f.ledger.borrow().fixed_act(id).unwrap().tally.unwrap();
    f.ledger
        .borrow()
        .musig2_chain_checked(f.checked.manifest.proposal.txid().unwrap(), true);
    assert!(matches!(
        private.step(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain
            },
            &chain_view(676, &[100])
        ),
        Err(tally_signing::Error::Chain)
    ));
    assert_eq!(
        f.ledger.borrow().fixed_act(id).unwrap().tally.as_ref(),
        Some(&before)
    );
    f.owner.close();
    assert!(private
        .step(
            &mut f.ledger.borrow_mut(),
            &f.checked,
            Signer {
                source: &source,
                domain: &domain
            },
            &chain_view(100, &[100])
        )
        .is_err());
    assert_eq!(capture.entries().len(), 1);
}

#[path = "tally_receipt_tests.rs"]
mod receipt_tests;

#[path = "tally_reservation_tests.rs"]
mod reservation_tests;
#[path = "tally_vector_preparation_tests.rs"]
mod vector_preparation_tests;

#[path = "tally_private_confirmation_tests.rs"]
mod private_confirmation_tests;

#[path = "tally_public_approval_tests.rs"]
mod public_approval_tests;

#[path = "tally_private_cost_tests.rs"]
mod private_cost;
