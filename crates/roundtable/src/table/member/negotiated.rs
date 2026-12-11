//! Bridge from authenticated negotiation into the existing software wallet owner.
//! Negotiation retains its exclusive journal and independent control transport for
//! the complete service lease, including after wallet activation.
use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::table::negotiation::{self as n, Outcome, Participant, WalletRegistry, Wire};

pub(super) struct Owner {
    pub participant: Participant,
    registry: StoreLayout,
    activated: bool,
    alias: Option<[u8; 32]>,
}
impl Owner {
    pub(super) fn activated(&self) -> bool {
        self.activated && self.participant.sealed()
    }
}
impl Member {
    pub(super) fn negotiation_work_observed(
        &self,
        now: u64,
        observed: Option<&mut super::status_observation::NegotiationRead>,
    ) -> WorkSnapshot {
        let Some(owner) = &self.negotiation else {
            return WorkSnapshot::default();
        };
        let schedule = if let Some(observed) = observed {
            let review = if observed.execution && owner.activated() {
                owner.participant.operating_review(now)
            } else {
                owner.participant.review(now)
            };
            let review = observed.review.insert(review);
            review
                .as_ref()
                .ok()
                .map(|r| (r.service_active, r.next_wake))
        } else {
            owner.participant.delivery_schedule(now).ok()
        };
        schedule.map_or_else(WorkSnapshot::default, |(active, next_wakeup_unix)| {
            WorkSnapshot {
                pending_publications: usize::from(active),
                next_wakeup_unix,
                ..Default::default()
            }
        })
    }

    /// Preserve the installation's cosmetic label independently of negotiated
    /// authority. The bounded setup wire deliberately has no name sidecars.
    pub fn retain_local_name(&mut self, name: Option<&str>) -> Result<(), OpenError> {
        let record = name
            .map(|name| {
                InitialMemberName::sign(
                    &self.context,
                    self.identity.my_slot,
                    name,
                    &self.seal.secret,
                )
            })
            .transpose()
            .map_err(|_| OpenError::BadName)?;
        self.ledger
            .freeze_initial_name(self.seal.public(), record.as_ref())
            .map_err(OpenError::Ledger)?;
        self.initial_name = record;
        Ok(())
    }
    pub(super) fn negotiated_configuration(&self) -> Option<n::Configuration> {
        if let Some(formed) = self.formed_configuration.get() {
            return Some(formed.clone());
        }
        let owner = self.negotiation.as_ref()?;
        let candidate = owner.participant.review(0).ok()?.candidate?;
        if owner.participant.sealed_configuration() == Some(candidate.id()) {
            let _ = self.formed_configuration.set(candidate.clone());
        }
        Some(candidate)
    }
    /// Whether the negotiated payment profile accepts this destination.
    pub fn accepts_recipient_script(&self, script: &bitcoin::Script) -> bool {
        self.negotiated_configuration().is_none_or(|configuration| {
            roundtable_core::negotiation::selection::recipient_type(script)
                .is_some_and(|kind| configuration.recipients.contains(&kind))
        })
    }
    /// Verified public agreement for registry reconciliation; never private
    /// negotiation snapshots or a mutating recovery-export operation.
    pub fn public_agreement(&self) -> Result<Option<Vec<u8>>, SpendError> {
        self.negotiation
            .as_ref()
            .map(|o| {
                o.participant
                    .public_agreement()
                    .map_err(|_| SpendError::InvalidPayment)
            })
            .transpose()
            .map(Option::flatten)
    }
    pub(super) fn check_negotiated_operation(
        &self,
        held: &crate::motion::merge::HeldMotion,
    ) -> Result<(), SpendError> {
        if let Some(configuration) = self.negotiated_configuration() {
            n::check_operating(&configuration, self.spending_policy()?, held)
                .map_err(|_| SpendError::InvalidPayment)?;
        }
        Ok(())
    }
    /// Run the new formation protocol and install the existing software wallet
    /// only after its explicit decision, recovery and shared alias registry gates.
    /// `layout` is the operating wallet store; the participant owns a separate
    /// formation store. All wallets in one app must use the same registry layout.
    pub fn negotiate(
        layout: &StoreLayout,
        participant: Participant,
        registry: StoreLayout,
        network: crate::Network,
        now: u64,
    ) -> Result<Self, OpenError> {
        let (intent, coordination, publisher, account) = participant
            .owner_parts()
            .map_err(|_| OpenError::IdentityMismatch)?;
        let core = intent.intent().map_err(|_| OpenError::IdentityMismatch)?;
        if core.chain != network.negotiation_chain() {
            return Err(OpenError::IdentityMismatch);
        }
        let review = participant
            .review(now)
            .map_err(|_| OpenError::IdentityMismatch)?;
        let identity = Identity {
            session_id: core.id(),
            wallet_id: core.wallet,
            network,
            members: core.members as usize,
            threshold: core.threshold as u16,
            my_slot: review.seat,
            table_created: core.table_created,
        };
        let relay_sets = RelaySets::new(core.formation_routes.clone(), core.wallet_routes.clone())
            .map_err(|_| OpenError::IdentityMismatch)?;
        // This context is a local adapter for operating-wallet messages. The
        // canonical Intent/Configuration remain the formation authority.
        let context = new_context(
            &identity,
            XOnlyPublicKey::from_slice(&core.founder).map_err(|_| OpenError::IdentityMismatch)?,
            core.root_commitment,
            &relay_sets,
            &core.name,
        )?;
        // A placeholder has no socket activity. Only an activated root installs
        // a table courier; setup/control are exclusively owned by Participant.
        let stream = if participant.is_restored() {
            participant
                .table_stream()
                .map_err(|_| OpenError::IdentityMismatch)?
        } else {
            participant
                .setup_stream()
                .map_err(|_| OpenError::IdentityMismatch)?
        };
        let mut member = Self::open_operating_store(
            layout,
            identity,
            context,
            core.name.clone(),
            relay_sets,
            (coordination, PublisherKey::from_secret(publisher), account),
            stream,
            now,
        )?;
        member.negotiation = Some(Owner {
            participant,
            registry,
            activated: false,
            alias: None,
        });
        member.refresh_negotiated(now).map_err(OpenError::Drive)?;
        if member.plane == Plane::Table {
            member
                .validate_tally_policy()
                .map_err(|_| OpenError::IdentityMismatch)?;
        }
        Ok(member)
    }
    // Open the operating ledger and its courier before attaching the durable
    // formation owner. No transport or private operation starts here.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_operating_store(
        layout: &StoreLayout,
        identity: Identity,
        context: Context,
        name: String,
        relay_sets: RelaySets,
        (coordination, publisher, account): (SecretKey, PublisherKey, AccountKey),
        stream: StreamKey,
        now: u64,
    ) -> Result<Self, OpenError> {
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(OpenError::Store)?;
        ledger
            .f0_context(&context.to_bytes(), &name)
            .map_err(OpenError::Ledger)?;
        let relays = relay_sets.formation().to_vec();
        let relay_list_hash = relay_list_hash(&relays);
        let courier = Courier::new(
            stream.addressing(),
            relays.clone(),
            0,
            Window {
                table_created: identity.table_created,
                backdate_margin: BACKDATE_MARGIN,
                now,
            },
        )
        .map_err(OpenError::Courier)?;
        let members = identity.members;
        let tally = ledger
            .tally_policy()
            .map_err(OpenError::Ledger)?
            .map(super::tally::State::new);
        Ok(Self {
            tally,
            receive_job: None,
            receive_receipts: None,
            negotiation: None,
            identity,
            context,
            name,
            initial_name: None,
            seal: SealKey::from_secret(coordination),
            publisher,
            publishers: vec![],
            account,
            stream,
            plane: Plane::Formation,
            table_root: None,
            courier,
            runtime: Runtime::production(),
            ledger,
            formation: Formation::new(members),
            certified: false,
            operating_policy: None,
            frost_scope: None,
            frost_share: None,

            fixed_offer_after: 19,
            fixed_inbox_after: 19,
            fixed_work_after: None,
            signing_delivery_after: None,
            signing_activation_cursor: None,
            fixed_session_turn: Default::default(),
            retired_signer_read: None,
            held_display: Default::default(),
            fixed_manifest_cache: Default::default(),
            fixed_inbox_check: None,
            fixed_public_after: None,
            relay_sets,
            relays,
            relay_list_hash,
            meter: WrapMeter::default(),
            joins: BTreeMap::new(),
            approved: false,
            last_down: 0,
            receive_retry_at: None,
            delivery_seals: Default::default(),
            spend_cache: spending::SpendCache::default(),
            p2mr: Default::default(),
            formed_configuration: std::cell::OnceCell::new(),
            advisory_snapshot: std::cell::RefCell::new(None),
        })
    }
    /// Read the decision and courier schedule without reopening recovery material.
    pub fn negotiation_invitation_status(
        &self,
        now: u64,
    ) -> Result<Option<n::InvitationStatus>, n::Error> {
        self.negotiation
            .as_ref()
            .map(|o| o.participant.invitation_status(now))
            .transpose()
    }
    /// Exact current candidate for explicit local user approval.
    pub fn negotiation_review(&self, now: u64) -> Result<Option<n::Review>, n::Error> {
        self.negotiation
            .as_ref()
            .map(|o| o.participant.review(now))
            .transpose()
    }

    /// Public recovery archive after unanimous approval. Formation secrets stay local.
    pub fn export_recovery(&mut self, now: u64) -> Result<Vec<u8>, n::Error> {
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .save_recovery(now)
    }
    /// The identical public FROST archive can restore any authenticated seat.
    /// Export only reads retained public evidence and does not satisfy this
    /// installation's backup readback gate or require current activation.
    pub fn export_frost_recovery(&self, now: u64) -> Result<Vec<u8>, n::Error> {
        self.negotiation
            .as_ref()
            .ok_or(n::Error::Unsupported)?
            .participant
            .export_frost_recovery(now)
    }
    /// Verify the saved common file before enabling this installation's wallet.
    pub fn verify_frost_recovery(&mut self, archive: &[u8], now: u64) -> Result<(), n::Error> {
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .verify_frost_recovery(archive, now)?;
        self.refresh_negotiated(now)
            .map_err(|_| n::Error::Storage)?;
        self.activate_signing_delivery(now)
            .map_err(|_| n::Error::Storage)
    }
    /// Approve only the exact candidate the caller showed to the user.
    pub fn approve_formation(&mut self, configuration: [u8; 32], now: u64) -> Result<(), n::Error> {
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .approve(configuration, now)?;
        self.refresh_negotiated(now).map_err(|_| n::Error::Storage)
    }
    /// One participant may refuse the setup; consent cannot be reversed afterward.
    pub fn reject_formation(&mut self, now: u64) -> Result<(), n::Error> {
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .reject(now)?;
        self.refresh_negotiated(now).map_err(|_| n::Error::Storage)
    }
    /// Canonical secret invitation for the negotiated protocol.
    pub fn negotiated_invitation(&self, seat: u8) -> Result<n::PrivateInvitation, n::Error> {
        self.negotiation
            .as_ref()
            .ok_or(n::Error::Unsupported)?
            .participant
            .invitation(seat)
    }
    /// Existing wallet owning the same descriptor policy, if activation found an alias.
    pub fn existing_policy_wallet(&self) -> Option<[u8; 32]> {
        self.negotiation.as_ref().and_then(|o| o.alias)
    }
    /// Authenticated current refusal facts, including conflict evidence retained after certification.
    pub fn negotiation_refusals(&self) -> Result<Vec<n::RefusalEvidence>, n::Error> {
        self.negotiation
            .as_ref()
            .map_or(Ok(vec![]), |o| o.participant.refusals())
    }
    /// Retain authenticated refusal evidence learned by an invitation observer.
    pub fn retain_negotiated_refusal(
        &mut self,
        proof: &n::RefusalEvidence,
        now: u64,
    ) -> Result<(), n::Error> {
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .retain_refusal(proof, now)?;
        self.refresh_negotiated(now).map_err(|_| n::Error::Storage)
    }
    #[cfg(test)]
    /// A released DKG contribution still needs this installation to retain its certified result.
    /// This duty also exists during normal, active key generation; it does not imply a stop.
    pub fn frost_retirement_blocked(&self) -> Result<bool, n::Error> {
        self.negotiation.as_ref().map_or(Ok(false), |o| {
            o.participant
                .review(0)
                .map(|r| r.frost.is_some_and(|f| f.retirement_blocked))
        })
    }
    /// Transfer a refused attempt's remaining delivery to a memberless owner.
    pub fn retire_negotiated(
        &mut self,
        layout: &StoreLayout,
        now: u64,
    ) -> Result<Participant, n::Error> {
        let frost_conflict = self.negotiation.as_ref().map_or(Ok(false), |owner| {
            owner
                .participant
                .review(now)
                .map(|review| review.outcome == Outcome::Conflict && review.frost.is_some())
        })?;
        if self.certified || (!self.is_cancelled() && !frost_conflict) {
            return Err(n::Error::Decision);
        }
        self.negotiation
            .as_mut()
            .ok_or(n::Error::Unsupported)?
            .participant
            .retire_refusal(layout, now)
    }
    pub(super) fn negotiated_accounts(&self) -> Result<Option<Vec<(u8, Xpub)>>, SpendError> {
        if self.negotiation.is_none() {
            return Ok(None);
        }
        let c = self
            .negotiated_configuration()
            .ok_or(SpendError::NotFormed)?;
        c.members
            .into_iter()
            .map(|(claim, key)| match key {
                n::KeyBinding::Hd { xpub, .. } => Ok((claim.seat, xpub)),
                _ => Err(SpendError::InvalidPayment),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
    pub(super) fn negotiated_delivery(
        &self,
        now: u64,
    ) -> Result<Option<super::super::delivery::FormationDeliverySnapshot>, DriveError> {
        let Some(owner) = &self.negotiation else {
            return Ok(None);
        };
        let r = owner
            .participant
            .review(now)
            .map_err(|_| DriveError::Ledger(LedgerError::ReopenRequired))?;
        self.negotiated_delivery_observed(&r).map(Some)
    }

    /// Derive delivery advice from this status observation's fresh review.
    /// Private to Member: callers cannot inject an arbitrary public Review.
    pub(super) fn negotiated_delivery_observed(
        &self,
        r: &n::Review,
    ) -> Result<super::super::delivery::FormationDeliverySnapshot, DriveError> {
        let owner = self.negotiation.as_ref().ok_or(DriveError::Seal)?;
        let originals = owner
            .participant
            .original_messages()
            .map_err(|_| DriveError::Seal)?;
        Ok(super::super::delivery::FormationDeliverySnapshot {
            replay_evidence_complete: originals.iter().any(|w| matches!(w.kind(), 7 | 9)),
            received: r.agreement_received,
            total: self.identity.members,
            local_receipt: r.local_agreement_receipt,
            phase: Some(if r.service_active {
                super::super::delivery::DeliveryPhase::Collecting
            } else {
                super::super::delivery::DeliveryPhase::Stopped
            }),
            service_eligible: r.service_active,
            service_deadline: Some(r.service_deadline),
            retry_available: true,
            next_wake: r.next_wake,
            unsupported_size: false,
            retained_artifacts: originals.len(),
            repair_generation: 0,
            repair_acknowledged: 0,
        })
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn drive_negotiation(&mut self, now: u64) -> Result<(), DriveError> {
        self.drive_negotiation_until(now, None)
    }
    pub(crate) fn drive_negotiation_until(
        &mut self,
        now: u64,
        deadline: Option<NativeDeadline>,
    ) -> Result<(), DriveError> {
        let owner = self.negotiation.as_mut().ok_or(DriveError::Seal)?;
        // Once this seat has formed, its remaining setup duty is delivery for
        // the members who have not. A delivery fault is not a reason to skip a
        // formed wallet's own turn; the poll is simply retried next turn. The
        // seal is read after the poll, which may itself have formed the seat.
        let polled = match deadline {
            Some(end) => owner.participant.poll_until(now, end),
            None => owner.participant.poll(now),
        };
        if polled.is_err() && !owner.participant.sealed() {
            return Err(DriveError::Ledger(LedgerError::ReopenRequired));
        }
        self.refresh_negotiated(now)
    }
    fn refresh_negotiated(&mut self, now: u64) -> Result<(), DriveError> {
        let owner = self.negotiation.as_mut().ok_or(DriveError::Seal)?;
        // Activation installed the exact sealed roster and operating policy.
        // Receipt delivery still runs above; it cannot change those originals.
        if owner.activated() {
            return owner
                .participant
                .check_store()
                .map_err(|_| DriveError::Ledger(LedgerError::ReopenRequired));
        }
        let review = owner
            .participant
            .review(now)
            .map_err(|_| DriveError::Seal)?;
        let wires = owner
            .participant
            .original_messages()
            .map_err(|_| DriveError::Seal)?;
        let mut claims = BTreeMap::new();
        for w in &wires {
            if let Wire::Claim { core, .. } = w {
                claims.entry(core.seat).or_insert((core.clone(), w.clone()));
            }
        }
        let claimed = claims.keys().filter(|&&seat| seat != 0).count();
        let draft = review.candidate.as_ref().map(n::Configuration::id);
        let approvals = wires
            .iter()
            .filter_map(|w| {
                let approved = match w {
                    Wire::Approval {
                        seat,
                        configuration,
                        ..
                    } => Some((*seat, *configuration)),
                    _ => {
                        {
                            w.frost_final_approval()
                        }
                    }
                };
                let (seat, configuration) = approved?;
                if Some(configuration) != draft {
                    return None;
                }
                let c = &claims.get(&seat)?.0;
                XOnlyPublicKey::from_slice(&c.coordination).ok()
            })
            .collect::<std::collections::BTreeSet<_>>();
        self.formation =
            Formation::observed(self.identity.members, claimed, draft, approvals.len());
        self.approved = review.approved;
        self.joins = claims
            .iter()
            .map(|(seat, (c, w))| {
                Ok((
                    *seat,
                    (
                        XOnlyPublicKey::from_slice(&c.coordination)
                            .map_err(|_| DriveError::Seal)?,
                        w.encode(),
                    ),
                ))
            })
            .collect::<Result<_, DriveError>>()?;
        self.certified = wires.iter().any(|wire| matches!(wire.kind(), 7 | 9));
        match review.outcome {
            Outcome::Conflict => self.formation.conflict(),
            Outcome::Rejected => {
                let seat = wires
                    .iter()
                    .find_map(|w| {
                        if let Wire::Reject { authority, .. } = w {
                            Some(authority.seat)
                        } else {
                            None
                        }
                    })
                    .unwrap_or(0);
                self.formation.cancel(seat);
            }
            _ => {}
        }
        if self.formation.is_stopped() {
            self.operating_policy = None;
            {
                self.frost_scope = None;
                self.frost_share = None;
            }
            return Ok(());
        }
        let backup_ready = {
            {
                review.frost.as_ref().is_none_or(|f| f.backup_verified)
            }
        };
        if !owner.activated && self.certified && review.admitted && self.approved && backup_ready {
            let mut registry = WalletRegistry::open(&owner.registry)
                .map_err(|_| DriveError::Ledger(LedgerError::Io))?;
            let (configuration, policy) = match owner
                .participant
                .activate_for_history(&mut registry, self.ledger.history_identity(), now)
                .map_err(|_| DriveError::Seal)?
            {
                n::Activation::ExistingWallet(wallet) => {
                    owner.alias = Some(wallet);
                    self.formation.conflict();
                    return Ok(());
                }
                n::Activation::Wallet {
                    configuration,
                    policy,
                } => (configuration, policy),
            };
            // This exact signed Configuration is immutable local operating policy.
            // Persist it before the table courier or any payment intake starts.
            self.ledger
                .select_proposal_policy(configuration.id())
                .map_err(DriveError::Ledger)?;
            if matches!(&policy, OperatingPolicy::KeyPath(KeyPathPolicy::Frost(_))) {
                self.frost_scope = owner
                    .participant
                    .frost_scope()
                    .map_err(|_| DriveError::Seal)?;
                self.frost_share = owner
                    .participant
                    .frost_share()
                    .map_err(|_| DriveError::Seal)?;
            }
            self.operating_policy = Some(policy);
            self.table_root = owner.participant.table_root();
            self.publishers = configuration
                .members
                .iter()
                .map(|(c, _)| {
                    XOnlyPublicKey::from_slice(&c.publisher).map_err(|_| DriveError::Seal)
                })
                .collect::<Result<_, _>>()?;
            self.relays = self.relay_sets.wallet().to_vec();
            self.relay_list_hash = relay_list_hash(&self.relays);
            let (stream, mut courier) = Self::courier_for(
                Plane::Table,
                &self.identity,
                self.table_root,
                self.publisher.public(),
                self.publishers.clone(),
                &self.relays,
                &self.ledger,
                now,
            )
            .map_err(|_| DriveError::Seal)?;
            if matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. })) {
                // Its state checkpoints share the table's stream under a `c` tag, as Tally's do.
                courier.enable_tally_index();
            }
            reseed_outbox_at(
                &self.ledger,
                &mut courier,
                Plane::Table,
                &self.relay_list_hash,
                now,
            )?;
            self.stream = stream;
            self.courier = courier;
            self.plane = Plane::Table;
            self.ledger
                .set_maintenance_context(self.publisher.public().serialize(), now);
            self.meter.start_spend();
            owner.activated = !configuration.choice.tally();
            if configuration.choice.tally() {
                // This runs before drive_once can prime the first nonce. The
                // exact profile is already in the unanimously signed agreement.
                self.enable_tally_preview(
                    (self.identity.network == crate::Network::Regtest).then_some(600),
                )
                .map_err(|error| match error {
                    SpendError::Store(e) => DriveError::Ledger(e),
                    _ => DriveError::Seal,
                })?;
                self.negotiation.as_mut().ok_or(DriveError::Seal)?.activated = true;
            }
        }
        Ok(())
    }
}
