//! Unbound supply through the owned courier/receive/storage path. Peers issue
//! authenticated public fixtures; only the observing Member is driven. No
//! private allocation or signing by those scripted peers is claimed here.
use super::*;
use crate::motion::{
    sign_protocol,
    signing_context::Preprocessor,
    tally_checkpoint::{Checkpoint, Window},
    tally_nonce::{Header, Offer},
    tally_policy::Policy,
};
use crate::table::member::TallyProposalReadiness as R;
use roundtable_core::motion::tally_inventory::MAX_OFFERS;

struct Fixture {
    f: ApprovalFixture,
    review: ReviewedPayment,
    policy: Policy,
    musig: bool,
}

impl Fixture {
    fn new(musig: bool) -> Self {
        let (mut members, layouts, wallet, psbt) =
            setup_profile(if musig { 3 } else { 2 }, 3, musig);
        let history = Arc::new(Mutex::new(History {
            completion_hints: true,
            ..Default::default()
        }));
        attach(&mut members, &history);
        let policy = members[0].ledger.tally_policy().unwrap().unwrap();
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "late public supply", NOW)
            .unwrap();
        Self {
            f: ApprovalFixture {
                members,
                layouts,
                wallet,
                history,
                txid: review.txid(),
                now: NOW,
            },
            review,
            policy,
            musig,
        }
    }

    fn offer(&self, owner: u8, generation: u64) -> Offer {
        let member = &self.f.members[usize::from(owner)];
        let domain = crate::store::nonce_domain::Secret::fresh(&mut OsEntropy).unwrap();
        let header = Header {
            scheme: member.fixed_scheme().unwrap(),
            owner,
            proposer: 0,
            count: 4,
            network: self.policy.network,
            wallet: self.policy.wallet,
            configuration: self.policy.configuration,
            owner_seal: self.policy.roster[usize::from(owner)].0,
            publisher: self.policy.roster[usize::from(owner)].1,
            history: self.policy.history,
            domain: domain.id(),
            policy: self.policy.id().unwrap(),
            salt: [generation as u8; 32],
            generation,
            anchor: NOW as u32,
            created_height: 150,
            created_block: ChainReader(150).block_hash(150).unwrap().to_byte_array(),
            expires_height: self.policy.timing.expiry(150).unwrap(),
        };
        let source = if self.musig {
            Preprocessor::musig2(
                member.musig2_policy().unwrap(),
                owner,
                &member.seal.secret,
                &member.account.software_key().unwrap().private_key,
            )
        } else {
            Preprocessor::frost(
                member.frost_policy().unwrap(),
                owner,
                &member.seal.secret,
                member.frost_share.as_deref().unwrap(),
            )
        };
        source.tally_offer(header, &self.policy, &domain).unwrap()
    }

    fn checkpoint(
        &self,
        owner: u8,
        offer: Option<&Offer>,
        previous: Option<&Checkpoint>,
    ) -> Checkpoint {
        let sequence = previous.map_or(1, |p| p.sequence + 1);
        Checkpoint {
            network: self.policy.network,
            wallet: self.policy.wallet,
            configuration: self.policy.configuration,
            policy: self.policy.id().unwrap(),
            owner: self.policy.roster[usize::from(owner)].0,
            sequence,
            timestamp: (NOW + sequence) as u32,
            previous: previous.map_or([0; 32], |p| p.digest().unwrap()),
            runtime: [7; 32],
            attempt: [sequence as u8; 32],
            context: [0; 32],
            plan: [0; 32],
            windows: offer
                .into_iter()
                .map(|o| Window {
                    header: o.header.id().unwrap(),
                    count: o.header.count,
                    unavailable: 0,
                })
                .collect(),
            delta: vec![],
        }
    }

    fn enqueue(&mut self, event: crate::socket::event::Minted) -> [u8; 32] {
        self.f.history.lock().unwrap().events.insert(
            crate::socket::event::lower_hex(&event.id),
            serde_json::from_slice(&event.event).unwrap(),
        );
        event.id
    }

    fn wrap(&mut self, owner: u8, seal: &[u8]) -> [u8; 32] {
        self.f.now += 1;
        let member = &self.f.members[usize::from(owner)];
        let event = crate::envelope::build::wrap_retained_seal(
            &member.stream,
            &member.publisher,
            &self.policy.wallet,
            seal,
            self.f.now,
            &mut OsEntropy,
        )
        .unwrap();
        self.enqueue(event)
    }

    fn publish_offer(&mut self, offer: &Offer) -> [u8; 32] {
        let member = &self.f.members[usize::from(offer.header.owner)];
        let seal = crate::envelope::build::build_seal(
            &member.stream,
            &member.seal,
            &Payload::FixedSigning {
                wallet_id: self.policy.wallet,
                unsigned_txid: Txid::all_zeros(),
                body: offer.encode().unwrap(),
            },
            &self.policy.wallet,
            u64::from(offer.header.anchor),
            &mut OsEntropy,
        )
        .unwrap();
        self.wrap(offer.header.owner, &seal)
    }

    fn publish_head(&mut self, owner: u8, cp: &Checkpoint) -> [u8; 32] {
        self.f.now = self.f.now.max(u64::from(cp.timestamp));
        let member = &self.f.members[usize::from(owner)];
        let event = crate::envelope::tally::build_original(
            &member.stream,
            &self.policy,
            owner,
            &member.seal,
            &member.publisher,
            cp,
            &mut OsEntropy,
        )
        .unwrap();
        let original = crate::envelope::tally::open_original(
            &event.event,
            &member.stream,
            &self.policy,
            owner,
            member.publisher.public(),
            crate::socket::event::Window {
                table_created: member.identity.table_created,
                backdate_margin: 0,
                now: self.f.now,
            },
        )
        .unwrap();
        self.enqueue(event);
        self.wrap(owner, original.seal())
    }

    fn step(&mut self) {
        self.f.now += 1;
        tick(
            &mut self.f.members[0],
            &self.f.wallet,
            &self.f.history,
            Some(self.f.txid),
            self.f.now,
        );
    }

    fn receive(&mut self, id: [u8; 32]) {
        for _ in 0..100 {
            self.step();
            if self.f.members[0].ledger.seen(&id).unwrap() {
                return;
            }
        }
        panic!("ordinary courier did not durably handle the authenticated event");
    }

    fn assert_pruned(&self, latest: &Checkpoint) {
        let m = &self.f.members[0];
        let (incomplete, heads) = m
            .ledger
            .tally_session_heads(&self.policy, &m.stream, 1)
            .unwrap();
        assert!(!incomplete);
        assert_eq!(
            heads.len(),
            1,
            "normal intake must actually prune the optional activation"
        );
        assert_eq!(heads[0].checkpoint(), latest);
    }

    fn assert_excluded(&mut self) {
        let m = &mut self.f.members[0];
        sample(m, 150);
        let supply = m
            .ledger
            .tally_peer_supply(
                &self.policy,
                &m.stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap(),
            )
            .unwrap();
        assert!(!supply.conflicted);
        assert_eq!(
            supply
                .candidates
                .iter()
                .map(|(owner, _, mask)| (*owner, *mask))
                .collect::<Vec<_>>(),
            vec![(2, 15)]
        );
        let status = m
            .tally_payment_status(&self.f.wallet, &self.f.txid)
            .unwrap()
            .unwrap();
        assert_eq!(status.signatures, 0);
        assert!(!status.approved && !status.completion_known);
        assert!(m
            .ledger
            .exact_authorization(&self.f.txid)
            .unwrap()
            .is_none());
        assert!(m
            .ledger
            .fixed_proposer_for_payment(&self.f.txid, 0)
            .unwrap()
            .is_none());
        assert!(m.ledger.fixed_payment(&self.f.txid).unwrap().is_none());
    }

    fn assert_readiness(&mut self) {
        self.f.members[0]
            .tally_proposal_readiness(&self.f.wallet, &self.f.txid)
            .unwrap();
        // Bounded discovery is distinct from each original live reader. Finish
        // only that discovery budget, as in the existing shortage fixtures.
        self.f.members[0].tally_test_expire_discovery(self.f.txid);
        let expected = if self.musig {
            R::InsufficientSupply
        } else {
            R::Ready
        };
        for _ in 0..100 {
            self.step();
            self.assert_excluded();
            if self.f.members[0]
                .tally_proposal_readiness(&self.f.wallet, &self.f.txid)
                .unwrap()
                == Some(expected)
            {
                let m = &mut self.f.members[0];
                if self.musig {
                    assert!(m
                        .tally_approval_preflight(&self.f.wallet, &self.review)
                        .is_err());
                    assert!(m
                        .commit_approval(&self.f.wallet, &Chain, &self.review, self.f.now)
                        .is_err());
                } else {
                    m.tally_approval_preflight(&self.f.wallet, &self.review)
                        .unwrap();
                    let stored = m.ledger.motion(&self.f.txid).unwrap().unwrap();
                    let context = m.fixed_context(&self.f.wallet, &stored.psbt, 0).unwrap();
                    let plan = m.tally_select_proposer_plan(&context, &stored).unwrap();
                    let manifest =
                        sign_protocol::Manifest::decode(&plan.encode().unwrap()).unwrap();
                    assert_eq!(manifest.offers.len(), 1);
                    assert!(
                        matches!(&manifest.offers[0], sign_protocol::ManifestOffer::Tally(o) if o.header.owner == 2)
                    );
                }
                self.assert_excluded();
                return;
            }
        }
        panic!("late offer did not preserve expected readiness {expected:?}");
    }

    fn reopen(&mut self) {
        drain_storage(&mut self.f.members[0]).unwrap();
        restart(
            &mut self.f.members[0],
            &self.f.layouts[0],
            "late-unbound-offer",
        );
        self.f.members[0].tally =
            Some(crate::table::member::tally::State::new(self.policy.clone()));
        attach(&mut self.f.members, &self.f.history);
    }

    fn cleanup(self) {
        drop(self.f.members);
        for layout in self.f.layouts {
            std::fs::remove_dir_all(layout.database.parent().unwrap()).unwrap();
        }
    }
}

fn late_offer(musig: bool, evict: bool, replay_first: bool) {
    let mut f = Fixture::new(musig);
    let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
    let old = f.offer(1, 1);
    let old_id = old.header.id().unwrap();
    if evict {
        let event = f.publish_offer(&old);
        f.receive(event);
    }
    let active = f.checkpoint(1, Some(&old), None);
    let event = f.publish_head(1, &active);
    f.receive(event);
    {
        let m = &f.f.members[0];
        assert!(m
            .ledger
            .tally_inventory_headers(&f.policy, &m.stream, 1)
            .unwrap()
            .contains(&old_id));
        let candidates = m
            .ledger
            .tally_peer_candidates(
                &f.policy,
                &m.stream,
                0,
                m.tally.as_ref().unwrap().view.as_ref().unwrap(),
            )
            .unwrap();
        assert_eq!(candidates.iter().map(|(owner, _, mask)| (*owner, *mask)).collect::<Vec<_>>(),
            if evict { vec![(1, 15)] } else { vec![] },
            "the evicted offer must be eligible before retirement; the delayed offer is not yet present");
    }
    let retired = f.checkpoint(1, None, Some(&active));
    let event = f.publish_head(1, &retired);
    f.receive(event);
    if evict {
        for generation in 2..MAX_OFFERS as u64 + 2 {
            let offer = f.offer(1, generation);
            let event = f.publish_offer(&offer);
            f.receive(event);
        }
    }
    let latest = f.checkpoint(1, None, Some(&retired));
    let event = f.publish_head(1, &latest);
    f.receive(event);
    let m = &f.f.members[0];
    let headers = m
        .ledger
        .tally_inventory_headers(&f.policy, &m.stream, 1)
        .unwrap();
    assert_eq!(headers.len(), if evict { MAX_OFFERS } else { 0 });
    assert!(!headers.contains(&old_id));
    f.assert_pruned(&latest);
    let healthy = f.offer(2, 1);
    let event = f.publish_offer(&healthy);
    f.receive(event);
    let cp = f.checkpoint(2, Some(&healthy), None);
    let event = f.publish_head(2, &cp);
    f.receive(event);
    f.assert_excluded();

    for reopen in [false, true] {
        if reopen {
            f.reopen();
        }
        if replay_first {
            let event = f.publish_head(1, &active);
            f.receive(event);
            f.assert_excluded();
        }
        let event = f.publish_offer(&old);
        f.receive(event);
        f.assert_excluded();
        let event = f.publish_head(1, &active);
        f.receive(event);
        let event = f.publish_offer(&old);
        f.receive(event);
        f.assert_excluded();
        f.assert_readiness();
        if evict {
            let m = &f.f.members[0];
            assert!(!m
                .ledger
                .tally_inventory_headers(&f.policy, &m.stream, 1)
                .unwrap()
                .contains(&old_id));
        }
    }
    assert!(capture.entries().is_empty());
    f.cleanup();
}

#[test]
fn tally_readiness_member_late_offer_after_head_replacement_both_schemes() {
    for musig in [false, true] {
        for replay_first in [false, true] {
            late_offer(musig, false, replay_first);
        }
    }
}

#[test]
fn tally_readiness_member_late_offer_after_cache_eviction_both_schemes() {
    for musig in [false, true] {
        late_offer(musig, true, false);
    }
}
