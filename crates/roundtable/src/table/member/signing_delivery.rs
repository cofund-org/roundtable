//! Common local send/read episode. Transport evidence never grants signing.
use super::*;
use crate::store::signing_delivery::{Action, Phase, Record, Stop};
use bitcoin::Txid;
use std::collections::BTreeSet;

/// Immutable facts recovered from an authenticated inner seal. Current
/// delivery membership, authorship requirements and receipts are checked by
/// the caller on every observation.
#[derive(Clone, Copy)]
struct DeliverySeal {
    logical: [u8; 32],
    author: XOnlyPublicKey,
    payment: Option<Txid>,
    lifecycle: bool,
}

impl DeliverySeal {
    fn for_delivery(
        self,
        local: XOnlyPublicKey,
        payment: Txid,
        action: Action,
        dependency: bool,
    ) -> Result<Option<[u8; 32]>, SpendError> {
        if (!dependency && self.author != local) || self.payment != Some(payment) {
            return Err(SpendError::InvalidPayment);
        }
        Ok((action != Action::Decline || self.lifecycle).then_some(self.logical))
    }
}

/// Bound the public proof cache to one maximum set of delivery originals.
/// Store only fixed-size facts, never ciphertext, payloads or permissions.
#[derive(Default)]
pub(super) struct DeliverySealCache(std::cell::RefCell<BTreeMap<[u8; 32], DeliverySeal>>);

impl DeliverySealCache {
    fn open(
        &self,
        stream: &StreamKey,
        wallet: &[u8; 32],
        seal: &[u8],
    ) -> Result<DeliverySeal, SpendError> {
        if seal.len() > crate::socket::event::MAX_EVENT_BYTES {
            return Err(SpendError::InvalidPayment);
        }
        let key = roundtable_core::crypto::sha256::hash_chunks([
            stream.public().serialize().as_slice(),
            wallet.as_slice(),
            seal,
        ]);
        if let Some(proof) = self.0.borrow().get(&key) {
            return Ok(*proof);
        }
        let opened = crate::envelope::open::open_seal(stream, wallet, seal)
            .map_err(|_| SpendError::InvalidPayment)?;
        let proof = DeliverySeal {
            logical: opened.logical_id,
            author: opened.author,
            payment: opened.payload.proposal_txid(),
            lifecycle: matches!(
                opened.payload,
                crate::envelope::payload::Payload::ProposalLifecycle { .. }
            ),
        };
        let mut cache = self.0.borrow_mut();
        if cache.len() >= MAX_DELIVERY_ORIGINALS {
            cache.clear();
        }
        cache.insert(key, proof);
        Ok(proof)
    }
}

const MAX_DELIVERY_ORIGINALS: usize = 512;

struct DeliveryOriginals {
    logical: BTreeSet<[u8; 32]>,
    dependencies: Option<crate::store::orderings::tally_delivery_store::DeliveryDependencies>,
}

/// The local action whose retained messages are being delivered.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaymentDeliveryKind {
    /// A saved local signing contribution.
    Contribution,
    /// This member's own signed decline statement.
    Decline,
}
/// Observed transport progress, never proof of peer receipt or Bitcoin completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaymentDeliveryPhase {
    /// Optional delivery evidence could not be read; no handoff is claimed.
    Unavailable,
    /// Local intent exists, but the complete outgoing publication is not yet retained.
    Preparing,
    /// At least one required original lacks acknowledgements on a relay majority.
    Sharing,
    /// Every required original has been acknowledged by a relay majority.
    Shared,
    /// A finite read for this exact outgoing set is in progress.
    Checking,
    /// The finite read's returned prefix has been committed and processed.
    Checked,
}
/// Read-only delivery evidence for this device's saved local action.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PaymentDelivery {
    /// The source of the local public messages.
    pub kind: PaymentDeliveryKind,
    /// Progress derived from originals, receipts and the local read episode.
    pub phase: PaymentDeliveryPhase,
    /// Number of routes in this wallet's current configured relay set.
    pub relay_count: u8,
    /// Minimum over all required messages, not one common set of relays.
    pub minimum_acknowledged_relays: u8,
    /// Number of originals in the complete retained publication.
    pub required_messages: u32,
    /// Required originals acknowledged by a strict relay majority.
    pub handed_off_messages: u32,
    /// Whether the local episode still permits bounded work at the supplied time.
    pub work_active: bool,
}

impl Member {
    /// Read-only projection of exact retained originals and their current-route
    /// receipts. Orphan episodes and received signatures do not create consent.
    pub fn payment_delivery(
        &self,
        txid: &bitcoin::Txid,
        now: u64,
    ) -> Result<Option<PaymentDelivery>, SpendError> {
        self.ensure_usable()?;
        let Some(state) = self.ledger.proposal_lifecycle(txid)? else {
            return Ok(None);
        };
        let Some(episode) = self
            .ledger
            .signing_delivery_episode(txid)?
            .filter(|e| e.incarnation == state.incarnation)
        else {
            return Ok(None);
        };
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            eprintln!("Tally original delivery window: owner={} txid={txid} generation={} start={} expires={} observed={now}",
                self.identity.my_slot, episode.generation, episode.started, episode.expires);
        }
        let decline = episode.action == Action::Decline;
        let approved = self
            .ledger
            .exact_authorization(txid)?
            .is_some_and(|a| !a.recovered && a.incarnation == state.incarnation);
        if state.discarded
            || (if decline {
                !state.local_declined
            } else {
                state.closed_by_declines || (!approved && !state.own_cells)
            })
        {
            return Ok(None);
        }
        let mut result = PaymentDelivery {
            kind: if decline {
                PaymentDeliveryKind::Decline
            } else {
                PaymentDeliveryKind::Contribution
            },
            phase: PaymentDeliveryPhase::Preparing,
            relay_count: self.relays.len() as u8,
            minimum_acknowledged_relays: 0,
            required_messages: 0,
            handed_off_messages: 0,
            work_active: self.ledger.signing_delivery_work_pending(txid, now)?,
        };
        if !decline && !state.own_cells {
            return Ok(Some(result));
        }
        let originals = match self.delivery_originals(txid, episode.action) {
            Ok(Some(originals)) => originals,
            Ok(None) => return Ok(Some(result)),
            Err(_) => {
                result.phase = PaymentDeliveryPhase::Unavailable;
                return Ok(Some(result));
            }
        };
        if originals.logical.is_empty() {
            return Ok(Some(result));
        }
        let routes = crate::socket::outbox::route_mask(self.relays.len());
        let outgoing = match self.ledger.measure_signing_outgoing(
            txid,
            self.seal.public(),
            self.relay_list_hash,
            routes,
            &originals.logical,
            originals.dependencies.as_ref(),
        ) {
            Ok(outgoing) => outgoing,
            // Optional transport evidence must not turn a valid Bitcoin review
            // into an error, nor does missing evidence mean zero acknowledgements.
            Err(_) => {
                result.phase = PaymentDeliveryPhase::Unavailable;
                return Ok(Some(result));
            }
        };
        result.required_messages = outgoing.messages as u32;
        result.handed_off_messages = outgoing.handed_off_messages as u32;
        result.minimum_acknowledged_relays = outgoing.minimum_acknowledged_relays;
        result.phase = if !outgoing.handed_off {
            PaymentDeliveryPhase::Sharing
        } else {
            match episode.phase {
                Phase::Reading { outbound, .. }
                    if outbound == outgoing.digest && episode.reading(now) =>
                {
                    PaymentDeliveryPhase::Checking
                }
                Phase::Checked { outbound, .. } if outbound == outgoing.digest => {
                    PaymentDeliveryPhase::Checked
                }
                _ => PaymentDeliveryPhase::Shared,
            }
        };
        Ok(Some(result))
    }

    fn delivery_originals(
        &self,
        txid: &bitcoin::Txid,
        action: Action,
    ) -> Result<Option<DeliveryOriginals>, SpendError> {
        let seals = if self.fixed_scheme().is_ok() && action != Action::Decline {
            let Some(refs) = self.ledger.fixed_delivery_publications(txid)? else {
                return Ok(None);
            };
            let mut seals = Vec::new();
            for (reference, multipart) in refs {
                let bytes = self.ledger.fixed_read(&reference)?;
                if multipart {
                    seals.extend(
                        crate::table::fixed_proposing::decode_originals(&bytes)
                            .map_err(|_| SpendError::InvalidPayment)?,
                    );
                } else {
                    seals.push(bytes);
                }
            }
            seals
        } else {
            self.ledger
                .retained_artifacts(txid)?
                .into_iter()
                .filter(|a| a.author == self.seal.public())
                .map(|a| a.seal_json)
                .collect()
        };
        let dependencies = if self.tally.is_some() && action != Action::Decline {
            let Some(value) = self.ledger.read_tally_delivery_dependencies(txid)? else {
                return Ok(None);
            };
            Some(value)
        } else {
            None
        };
        let extra = dependencies
            .as_ref()
            .map_or(&[][..], |d| d.seals.as_slice());
        if seals.len() + extra.len() > MAX_DELIVERY_ORIGINALS {
            return Err(SpendError::TooLarge);
        }
        let dependency_seals: BTreeSet<&[u8]> = extra.iter().map(Vec::as_slice).collect();
        let mut originals = BTreeSet::new();
        for seal in seals.iter().chain(extra) {
            let proof = self
                .delivery_seals
                .open(&self.stream, &self.identity.wallet_id, seal)?;
            let dependency = dependency_seals.contains(seal.as_slice());
            if let Some(id) = proof.for_delivery(self.seal.public(), *txid, action, dependency)? {
                originals.insert(id);
            }
        }
        Ok(Some(DeliveryOriginals {
            logical: originals,
            dependencies,
        }))
    }

    /// Whether this turn serviced a live original finite read, including its
    /// completion. This is only a scheduling hint; an expired, refused or
    /// already-finished read does not retain foreground priority.
    pub(super) fn progress_signing_delivery(&mut self, now: u64) -> Result<bool, SpendError> {
        self.courier.observation_processed();
        self.ledger.settle_signing_delivery_completions(now)?;
        self.release_unowned_observation(now)?;
        let open = self
            .ledger
            .signing_delivery_open(self.signing_delivery_after)?;
        let selected = open
            .iter()
            .find(|(txid, _)| {
                self.signing_delivery_after
                    .is_none_or(|after| *txid > after)
            })
            .or_else(|| open.first())
            .cloned();
        let Some((txid, e)) = selected else {
            return Ok(false);
        };
        self.signing_delivery_after = Some(txid);
        if !e.live(now) {
            return Ok(false);
        }
        let state = self
            .ledger
            .proposal_lifecycle(&txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        if state.quorum_complete && e.action != Action::Decline {
            if state.chain_own_present {
                self.ledger.record_signing_delivery(Record::Stopped {
                    txid: txid.to_byte_array(),
                    generation: e.generation,
                    at: now,
                    reason: Stop::Complete,
                })?;
            } else if !matches!(e.phase, Phase::Broadcasting { .. }) {
                self.ledger.record_signing_delivery(Record::Broadcast {
                    txid: txid.to_byte_array(),
                    generation: e.generation,
                    at: now,
                })?;
            }
            return Ok(false);
        }
        let approved = self
            .ledger
            .exact_authorization(&txid)?
            .is_some_and(|a| !a.recovered);
        let authorized = match e.action {
            Action::Approval => approved,
            Action::Decline => state.local_declined,
            Action::Resume => approved || state.own_cells,
        };
        if !authorized {
            self.ledger.record_signing_delivery(Record::Stopped {
                txid: txid.to_byte_array(),
                generation: e.generation,
                at: now,
                reason: Stop::Unavailable,
            })?;
            return Ok(false);
        }
        if self.tally.is_some() && e.action != Action::Decline {
            self.tally_progress_dependencies(&txid, now)?;
        }
        let Some(originals) = self.delivery_originals(&txid, e.action)? else {
            return Ok(false);
        };
        let routes = crate::socket::outbox::route_mask(self.relays.len());
        let outgoing = self.ledger.measure_signing_outgoing(
            &txid,
            self.seal.public(),
            self.relay_list_hash,
            routes,
            &originals.logical,
            originals.dependencies.as_ref(),
        )?;
        if matches!(e.phase,Phase::Reading {outbound,..} | Phase::Checked {outbound,..} if outbound!=outgoing.digest)
        {
            self.ledger.record_signing_delivery(Record::Sending {
                txid: txid.to_byte_array(),
                generation: e.generation,
                at: now,
                outbound: outgoing.digest,
            })?;
            return Ok(false);
        }
        if !outgoing.handed_off {
            return Ok(false);
        }
        if let Phase::Reading {
            outbound,
            observation,
            until,
            ..
        } = e.phase
        {
            if outbound == outgoing.digest {
                // A read past its own time limit is over; only new local
                // messages (a different digest, above) start another one.
                if !e.reading(now) {
                    return Ok(false);
                }
                self.tally_interrupt_repair();
                if self.courier.observation_progress(observation).is_none() {
                    self.courier
                        .begin_fresh_observation(observation, now)
                        .map_err(|_| SpendError::Signing)?;
                }
                self.courier.prioritize_observation(
                    observation,
                    crate::elapsed::Deadline::after(Duration::from_secs(until - now))
                        .map_err(|_| SpendError::Signing)?,
                );
                if let Some(progress) = self.courier.observation_progress(observation) {
                    #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                    if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                        eprintln!("Tally handoff observation={observation} at={now} processed={} routes={routes}", progress.processed_routes);
                        self.courier.trace_observation(observation, now);
                    }
                    if progress.processed_routes.count_ones() > routes.count_ones() / 2
                        && !self.ledger.signing_reduction_pending(&txid)?
                    {
                        self.ledger.record_signing_delivery(Record::Checked {
                            txid: txid.to_byte_array(),
                            generation: e.generation,
                            at: now,
                            outbound,
                            observation,
                            processed: progress.processed_routes,
                        })?;
                    }
                }
                return Ok(true);
            }
        }
        if matches!(e.phase,Phase::Checked{outbound,..} if outbound==outgoing.digest) {
            return Ok(false);
        }
        // A single finite reader retains its immutable cut. Other local
        // payments still sign/aggregate; their send fences wait their turn.
        if self.ledger.signing_delivery_other_read(&txid, now)? {
            return Ok(false);
        }
        self.tally_interrupt_repair();
        let observation = self.ledger.next_signing_observation()?;
        let publishers =
            u8::try_from(self.publishers.len()).map_err(|_| SpendError::InvalidPayment)?;
        let seconds = roundtable_core::runtime::delivery::handoff_read_seconds(
            publishers,
            routes.count_ones() as u8,
        )
        .ok_or(SpendError::InvalidPayment)?;
        // Select and persist once. Existing reads use their saved absolute
        // deadline, independent of later policy, topology or clock changes.
        let until = e.expires.min(now.saturating_add(seconds));
        self.ledger.record_signing_delivery(Record::Read {
            until,
            txid: txid.to_byte_array(),
            generation: e.generation,
            at: now,
            outbound: outgoing.digest,
            observation,
            routes,
        })?;
        self.courier
            .begin_fresh_observation(observation, now)
            .map_err(|_| SpendError::Signing)?;
        self.courier.prioritize_observation(
            observation,
            crate::elapsed::Deadline::after(Duration::from_secs(until.saturating_sub(now)))
                .map_err(|_| SpendError::Signing)?,
        );
        Ok(true)
    }
}

impl Member {
    /// A courier's history walk belongs to the read that started it: a
    /// hand-off read or a Tally repair. Once neither owns it (the read was
    /// checked, stopped or ran out of its own time), end it. Nothing waits for
    /// its pages, and left running it would fetch the same pages again and
    /// again. Ending it keeps its page epoch, so a late page cannot complete a
    /// later read; ordinary history recovery carries on.
    fn release_unowned_observation(&mut self, now: u64) -> Result<(), SpendError> {
        let episode = self.courier.observation_episode();
        if episode == 0 || self.ledger.signing_read_owns(episode, now)? {
            return Ok(());
        }
        if self.tally_repair_owns_observation(episode) {
            return Ok(());
        }
        self.courier.interrupt_observation();
        Ok(())
    }
}

impl Member {
    /// Earliest deadline of eligible local signing delivery work. Other
    /// relays' outstanding refresh copies alone do not extend this deadline.
    pub fn signing_delivery_deadline(&self, now: u64) -> Result<Option<u64>, SpendError> {
        self.ledger
            .signing_delivery_deadline(now)
            .map_err(Into::into)
    }

    /// Earliest eligible payment delivery deadline, excluding app-open work
    /// such as initial nonce supply. Hosts use this to give actual payments
    /// priority without starving formation during startup preprocessing.
    pub fn payment_delivery_deadline(&self, now: u64) -> Result<Option<u64>, SpendError> {
        self.ledger
            .payment_delivery_deadline(now)
            .map_err(Into::into)
    }
}

impl Member {
    /// Explicit local app-open/retry activation. It renews transport work only;
    /// saved approval, nonce ownership and transaction validity are unchanged.
    pub fn activate_signing_delivery(&mut self, now: u64) -> Result<(), SpendError> {
        self.ensure_usable()?;
        if self.plane != Plane::Table || !self.is_formed() {
            return Ok(());
        }
        let activation = self.ledger.activate_signing_delivery(now)?;
        self.signing_activation_cursor = Some((activation.generation, None));
        Ok(())
    }
    fn initial_supply_handed_off(&self) -> Result<bool, SpendError> {
        let Ok(scheme) = self.fixed_scheme() else {
            return Ok(true);
        };
        let configuration = self
            .ledger
            .current_configuration_id()?
            .ok_or(SpendError::NotFormed)?;
        let windows = self.ledger.nonce_windows()?;
        let routes = crate::socket::outbox::route_mask(self.relays.len());
        let handed_off = self
            .ledger
            .handed_off_offer_windows(&self.relay_list_hash, routes)?;
        for proposer in 0..self.identity.members as u8 {
            if proposer == self.identity.my_slot {
                continue;
            }
            let profile = self.fixed_profile(proposer, 32)?;
            let needed = profile
                .groups()
                .map_err(|_| SpendError::InvalidPayment)?
                .iter()
                .filter(|group| **group & (1u32 << self.identity.my_slot) != 0)
                .count()
                * 32;
            let mut shared = 0usize;
            for (id, window) in &windows.windows {
                let scope = &window.descriptor.scope;
                if scope.wallet != self.identity.wallet_id
                    || scope.configuration != configuration
                    || scope.owner != self.seal.public().serialize()
                    || scope.proposer != proposer
                    || scope.scheme != scheme
                    || window.retired.is_some()
                    || window.used() != 0
                    || self.ledger.fixed_window_has_active_work(*id)?
                {
                    continue;
                }
                if handed_off.contains(id) {
                    shared += usize::from(window.descriptor.count);
                }
            }
            if shared < needed {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub(super) fn progress_signing_activation(&mut self, now: u64) -> Result<(), SpendError> {
        let Some(a) = self
            .ledger
            .signing_delivery_activation()?
            .filter(|a| !a.closed)
        else {
            return Ok(());
        };
        if self.signing_activation_cursor.as_ref().map(|(id, _)| *id) != Some(a.generation) {
            self.signing_activation_cursor = Some((a.generation, None));
        }
        let after = self
            .signing_activation_cursor
            .and_then(|(_, cursor)| cursor);
        let supplied = if a.live(now) {
            self.initial_supply_handed_off()?
        } else {
            false
        };
        let next = self
            .ledger
            .progress_delivery_activation(after, now, supplied)?;
        self.signing_activation_cursor = Some((a.generation, next));
        Ok(())
    }
}

#[cfg(test)]
mod seal_proof_tests {
    use super::*;

    /// Measure warm authentication-cache lookup only. This is not a signing,
    /// relay-read, application latency or maximum-workload qualification.
    #[test]
    #[ignore = "diagnostic; 100 warm lookups per fixed approval shape"]
    fn delivery_seal_cache_warm_cost() {
        struct FixedEntropy;
        impl crate::socket::seams::Entropy for FixedEntropy {
            fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
                bytes.fill(42);
                Some(())
            }
        }
        let wallet = [5; 32];
        let stream = StreamKey::derive(Plane::Table, &[2; 32], &wallet).unwrap();
        let author = StreamKey::derive(Plane::Table, &[3; 32], &wallet).unwrap();
        let txid = Txid::from_byte_array([7; 32]);
        for (scheme, groups) in [
            ("musig2", vec![(1 << 20) - 1]),
            ("frost", vec![7, 11, 13, 19, 21, 25]),
        ] {
            let body = crate::motion::sign_protocol::Approval {
                manifest: [9; 32],
                author: 0,
                contributions: groups
                    .iter()
                    .map(|group| crate::motion::sign_protocol::Contribution {
                        group: *group,
                        partials: vec![[1; 32]; 32],
                    })
                    .collect(),
            }
            .encode()
            .unwrap();
            // Fixed fixture entropy applies only to this encrypted test carrier.
            // No FROST/MuSig2 secret nonce or signing operation is performed.
            let seal = crate::envelope::build::build_seal(
                &stream,
                &author,
                &Payload::FixedSigning {
                    wallet_id: wallet,
                    unsigned_txid: txid,
                    body,
                },
                &wallet,
                123,
                &mut FixedEntropy,
            )
            .unwrap();
            let cache = DeliverySealCache::default();
            let expected = cache.open(&stream, &wallet, &seal).unwrap().logical;
            let mut micros = Vec::with_capacity(100);
            for _ in 0..100 {
                let start = crate::clock::Instant::now();
                let hit = std::hint::black_box(
                    cache
                        .open(&stream, &wallet, std::hint::black_box(&seal))
                        .unwrap(),
                );
                micros.push(start.elapsed().as_micros());
                assert_eq!(
                    hit.for_delivery(author.public(), txid, Action::Approval, false)
                        .unwrap(),
                    Some(expected)
                );
            }
            assert_eq!(cache.0.borrow().len(), 1);
            micros.sort_unstable();
            eprintln!(
                "Delivery cache cost: scheme={scheme} groups={} inputs=32 seal_bytes={} seal_sha256={} samples={} p50_us={} p95_us={} max_us={}",
                groups.len(), seal.len(), bitcoin::hashes::sha256::Hash::hash(&seal),
                micros.len(), micros[49], micros[94], micros[99],
            );
        }
    }

    #[test]
    fn cached_delivery_seals_still_require_exact_bytes_scope_author_and_payment() {
        let wallet = [5; 32];
        let stream = StreamKey::derive(Plane::Table, &[2; 32], &wallet).unwrap();
        let other = StreamKey::derive(Plane::Table, &[3; 32], &wallet).unwrap();
        let txid = Txid::from_byte_array([7; 32]);
        let seal = crate::envelope::build::build_seal(
            &stream,
            &other,
            &Payload::FixedSigning {
                wallet_id: wallet,
                unsigned_txid: txid,
                body: crate::motion::sign_protocol::Approval {
                    manifest: [9; 32],
                    author: 1,
                    contributions: vec![crate::motion::sign_protocol::Contribution {
                        group: 3,
                        partials: vec![[1; 32]],
                    }],
                }
                .encode()
                .unwrap(),
            },
            &wallet,
            123,
            &mut OsEntropy,
        )
        .unwrap();
        let cache = DeliverySealCache::default();
        let first = cache.open(&stream, &wallet, &seal).unwrap();
        assert!(first
            .for_delivery(stream.public(), txid, Action::Approval, true)
            .unwrap()
            .is_some());
        let hit = cache.open(&stream, &wallet, &seal).unwrap();
        assert_eq!(hit.logical, first.logical);
        assert!(hit
            .for_delivery(stream.public(), txid, Action::Approval, false)
            .is_err());
        assert!(hit
            .for_delivery(
                other.public(),
                Txid::from_byte_array([8; 32]),
                Action::Approval,
                false
            )
            .is_err());
        assert_eq!(
            hit.for_delivery(other.public(), txid, Action::Decline, false)
                .unwrap(),
            None
        );
        let mut forged = seal.clone();
        let signature = forged.windows(7).position(|s| s == br#""sig":""#).unwrap() + 7;
        forged[signature] = if forged[signature] == b'a' {
            b'b'
        } else {
            b'a'
        };
        assert!(cache.open(&stream, &wallet, &forged).is_err());
        assert!(cache.open(&other, &wallet, &seal).is_err());
        assert!(cache.open(&stream, &[6; 32], &seal).is_err());
        assert_eq!(cache.0.borrow().len(), 1);
    }
}
