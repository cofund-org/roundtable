//! Versioned compact payloads inside the existing authenticated journal frames.
use super::latch::LatchRecord;
use super::proposals::{ExactAuthorization, LifecycleJournal};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Record {
    /// Atomic local F1 and exact-input-family fence in the current profile.
    /// The journal position commits the prior set; later arrivals are excluded.
    /// One commit: exact local consent plus the immutable proposer allocation.
    FixedProposerAuthorization {
        authorization: ExactAuthorization,
        prepared: Box<super::fixed_proposals::Record>,
    },
    /// Real F1 plus its proposer host fence, even while nonce supply is absent.
    FixedPaymentAuthorization {
        authorization: ExactAuthorization,
        host_binding: [u8; 32],
    },
    Admission(super::orderings::admission::Record),
    AdmissionEffect {
        ticket: [u8; 32],
        record: Box<Record>,
    },
    OperatingPolicy {
        configuration: [u8; 32],
    },

    NonceWindow(super::nonce_windows::Record),
    NonceDomain(super::nonce_domain::Record),
    TallyCheckpoint(super::tally_checkpoints::Record),
    TallySupply(super::tally_supply::Record),
    TallyPrivate(super::tally_private::Record),
    TallyMode(Vec<u8>),
    FixedAct(super::fixed_acts::Record),
    SigningDelivery(super::signing_delivery::Record),
    FixedNonce {
        act: [u8; 32],
        record: super::nonce_windows::Record,
    },

    FrostFormation(super::frost_formation::Record),
    FrostWalletPolicy(super::frost_formation::RegistryClaim),

    Authorization(ExactAuthorization),
    Lifecycle(LifecycleJournal),
    Negotiation(Vec<u8>),
    WalletPolicy {
        policy: [u8; 32],
        wallet: [u8; 32],
        history: [u8; 32],
    },
    NegotiationHandoff {
        setup: [u8; 32],
        seat: u8,
        target: [u8; 32],
    },
    /// S17: a payment reduced to history, or its physical cleanup finished.
    Settlement(super::settlement::Record),
}

fn json_frame<T: serde::Serialize>(prefix: &[u8], value: &T) -> Option<Vec<u8>> {
    let mut frame = Vec::with_capacity(128);
    frame.extend_from_slice(prefix);
    serde_json::to_writer(&mut frame, value).ok()?;
    Some(frame)
}

impl Record {
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        let bytes = match self {
            Self::TallyMode(policy) => {
                let p = crate::motion::tally_policy::Policy::decode(policy).ok()?;
                if p.encode().ok()? != *policy {
                    return None;
                }
                let mut bytes = vec![33, 1];
                bytes.extend(policy);
                bytes
            }
            Self::TallyCheckpoint(record) => record.encode().ok()?,
            Self::TallySupply(record) => record.encode().ok()?,
            Self::TallyPrivate(record) => record.encode().ok()?,
            Self::NonceDomain(record) => json_frame(&[29, 1], record)?,
            Self::Settlement(record) => json_frame(&[28, 1], record)?,
            Self::SigningDelivery(record) => {
                let bytes = json_frame(&[27, 1], record)?;
                if bytes.len().checked_add(82)? > super::signing_delivery::FRAME {
                    return None;
                }
                bytes
            }
            Self::FixedPaymentAuthorization {
                authorization,
                host_binding,
            } => {
                if *host_binding == [0; 32]
                    || authorization.recovered
                    || authorization.state != super::latch::LatchState::Signing
                {
                    return None;
                }
                let mut bytes = vec![26, 1];
                bytes.extend(host_binding);
                bytes.extend(Self::Authorization(authorization.clone()).encode()?);
                bytes
            }
            Self::FixedProposerAuthorization {
                authorization,
                prepared,
            } => {
                use bitcoin::hashes::Hash;
                let super::fixed_proposals::Record::Prepared {
                    txid, authority, ..
                } = prepared.as_ref()
                else {
                    return None;
                };
                if authorization.recovered
                    || authorization.state != super::latch::LatchState::Signing
                    || authorization.txid.to_byte_array() != *txid
                    || authorization.baseline_commitment != authority.baseline
                    || authorization.review_commitment != authority.review
                    || authorization.incarnation != authority.incarnation
                {
                    return None;
                }
                let auth = Self::Authorization(authorization.clone()).encode()?;
                let mut bytes = vec![25, 1];
                bytes.extend(u16::try_from(auth.len()).ok()?.to_be_bytes());
                bytes.extend(auth);
                bytes.extend(super::fixed_proposals::encode_prepared(prepared)?);
                bytes
            }

            Self::OperatingPolicy { configuration } => {
                let mut b = vec![19, 1];
                b.extend(configuration);
                b
            }
            Self::AdmissionEffect { ticket, record } => {
                record.admission_effect_txid()?;
                let mut b = vec![18, 1];
                b.extend(ticket);
                b.extend(record.encode()?);
                b
            }
            Self::Admission(record) => json_frame(&[17, 1], record)?,

            Self::FrostWalletPolicy(claim) => {
                let mut bytes = vec![15, 1, 33];
                bytes.extend(claim.script);
                bytes.extend(claim.policy);
                bytes.extend(claim.wallet);
                bytes.extend(claim.history);
                bytes
            }
            Self::FrostFormation(record) => json_frame(&[15, 1, 32], record)?,

            Self::FixedAct(super::fixed_acts::Record::Proposer(
                prepared @ super::fixed_proposals::Record::Prepared { .. },
            )) => {
                let mut b = vec![23, 1, 2];
                b.extend(super::fixed_proposals::encode_prepared(prepared)?);
                b
            }
            Self::FixedAct(record) => json_frame(&[23, 1, 0], record)?,
            Self::FixedNonce { act, record } => {
                let mut b = vec![23, 1, 1];
                b.extend(act);
                serde_json::to_writer(&mut b, record).ok()?;
                b
            }
            Self::NonceWindow(record) => json_frame(&[22, 1], record)?,

            Self::WalletPolicy {
                policy,
                wallet,
                history,
            } => {
                let mut bytes = vec![35];
                bytes.extend_from_slice(policy);
                bytes.extend_from_slice(wallet);
                bytes.extend_from_slice(history);
                bytes
            }
            Self::NegotiationHandoff {
                setup,
                seat,
                target,
            } => {
                let mut bytes = vec![7];
                bytes.extend_from_slice(setup);
                bytes.push(*seat);
                bytes.extend_from_slice(target);
                bytes
            }
            Self::Negotiation(wire) => {
                let mut bytes = vec![6];
                bytes.extend_from_slice(wire);
                bytes
            }
            Self::Authorization(record) => {
                let mut bytes = vec![
                    4,
                    1,
                    u8::from(record.recovered),
                    u8::from(record.terms_id.is_some()),
                ];
                bytes.extend_from_slice(&record.incarnation.to_be_bytes());
                bytes.extend_from_slice(&record.baseline_commitment);
                bytes.extend_from_slice(&record.review_commitment);
                bytes.extend_from_slice(&record.terms_id.unwrap_or([0; 32]));
                bytes.extend_from_slice(&LatchRecord::from(record).encode());
                bytes
            }
            Self::Lifecycle(record) => json_frame(&[5, 1], record)?,
        };
        (bytes.len() <= super::log::MAX_PAYLOAD_BYTES).then_some(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > super::log::MAX_PAYLOAD_BYTES {
            return None;
        }
        // The binary record families below validate their own framing. JSON and
        // composite records share the same canonical re-encoding check.
        let record = match bytes {
            [33, 1, policy @ ..] => Self::TallyMode(policy.to_vec()),
            [32, ..] => {
                return super::tally_private::Record::decode(bytes)
                    .ok()
                    .map(Self::TallyPrivate)
            }
            [31, ..] => {
                return super::tally_supply::Record::decode(bytes)
                    .ok()
                    .map(Self::TallySupply)
            }
            [30, ..] => {
                return super::tally_checkpoints::Record::decode(bytes)
                    .ok()
                    .map(Self::TallyCheckpoint)
            }
            [29, 1, body @ ..] => Self::NonceDomain(serde_json::from_slice(body).ok()?),
            [28, 1, body @ ..] => Self::Settlement(serde_json::from_slice(body).ok()?),
            [27, 1, body @ ..] => Self::SigningDelivery(serde_json::from_slice(body).ok()?),
            [26, 1, body @ ..] => {
                let (host_binding, rest) = body.split_first_chunk::<32>()?;
                let Self::Authorization(authorization) = Self::decode(rest)? else {
                    return None;
                };
                Self::FixedPaymentAuthorization {
                    authorization,
                    host_binding: *host_binding,
                }
            }
            [25, 1, hi, lo, body @ ..] => {
                let len = usize::from(u16::from_be_bytes([*hi, *lo]));
                let (authority, prepared) = body.split_at_checked(len)?;
                let Self::Authorization(authorization) = Self::decode(authority)? else {
                    return None;
                };
                Self::FixedProposerAuthorization {
                    authorization,
                    prepared: Box::new(super::fixed_proposals::decode_prepared(prepared)?),
                }
            }
            [19, 1, body @ ..] => {
                return Some(Self::OperatingPolicy {
                    configuration: body.try_into().ok()?,
                })
            }
            [18, 1, body @ ..] => {
                let (ticket, effect) = body.split_first_chunk::<32>()?;
                Self::AdmissionEffect {
                    ticket: *ticket,
                    record: Box::new(Self::decode(effect)?),
                }
            }
            [17, 1, body @ ..] => Self::Admission(serde_json::from_slice(body).ok()?),
            [15, 1, 33, ..] if bytes.len() == 131 => {
                return Some(Self::FrostWalletPolicy(
                    super::frost_formation::RegistryClaim {
                        script: bytes[3..35].try_into().ok()?,
                        policy: bytes[35..67].try_into().ok()?,
                        wallet: bytes[67..99].try_into().ok()?,
                        history: bytes[99..131].try_into().ok()?,
                    },
                ))
            }
            [15, 1, 32, body @ ..] => Self::FrostFormation(serde_json::from_slice(body).ok()?),
            [23, 1, 0, body @ ..] => Self::FixedAct(serde_json::from_slice(body).ok()?),
            [23, 1, 2, body @ ..] => Self::FixedAct(super::fixed_acts::Record::Proposer(
                super::fixed_proposals::decode_prepared(body)?,
            )),
            [23, 1, 1, body @ ..] => {
                let (act, payload) = body.split_first_chunk::<32>()?;
                Self::FixedNonce {
                    act: *act,
                    record: serde_json::from_slice(payload).ok()?,
                }
            }
            [22, 1, body @ ..] => Self::NonceWindow(serde_json::from_slice(body).ok()?),
            [4, 1, ..] => {
                let recovered = match bytes.get(2)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let has_terms = match bytes.get(3)? {
                    0 => false,
                    1 => true,
                    _ => return None,
                };
                let incarnation = u64::from_be_bytes(bytes.get(4..12)?.try_into().ok()?);
                let baseline_commitment = bytes.get(12..44)?.try_into().ok()?;
                let review_commitment = bytes.get(44..76)?.try_into().ok()?;
                let terms: [u8; 32] = bytes.get(76..108)?.try_into().ok()?;
                if !has_terms && terms != [0; 32] {
                    return None;
                }
                let record = LatchRecord::decode(bytes.get(108..)?)?;
                return Some(Self::Authorization(ExactAuthorization {
                    txid: record.txid,
                    outpoints: record.outpoints,
                    baseline_commitment,
                    review_commitment,
                    terms_id: has_terms.then_some(terms),
                    incarnation,
                    recovered,
                    state: record.state,
                }));
            }
            [5, 1, body @ ..] => Self::Lifecycle(serde_json::from_slice(body).ok()?),
            [6, raw @ ..] => {
                let wire = crate::table::negotiation::Wire::decode(raw).ok()?;
                return matches!(wire.kind(), 4 | 5).then(|| Self::Negotiation(raw.to_vec()));
            }
            [35, ..] if bytes.len() == 97 => {
                return Some(Self::WalletPolicy {
                    policy: bytes[1..33].try_into().ok()?,
                    wallet: bytes[33..65].try_into().ok()?,
                    history: bytes[65..97].try_into().ok()?,
                })
            }
            [7, ..] if bytes.len() == 66 && bytes[33] < 20 => {
                return Some(Self::NegotiationHandoff {
                    setup: bytes[1..33].try_into().ok()?,
                    seat: bytes[33],
                    target: bytes[34..66].try_into().ok()?,
                })
            }
            _ => return None,
        };
        (record.encode()?.as_slice() == bytes).then_some(record)
    }

    pub(crate) fn authorization(&self) -> Option<&ExactAuthorization> {
        match self {
            Self::Authorization(exact)
            | Self::FixedProposerAuthorization {
                authorization: exact,
                ..
            }
            | Self::FixedPaymentAuthorization {
                authorization: exact,
                ..
            } => Some(exact),
            _ => None,
        }
    }
    /// The payment a record writes per-payment state for. A settled payment
    /// refuses every such record. Records keyed by an act, proposal, ticket,
    /// scope or execution id return `None`: settlement removed what they name,
    /// so their own fold refuses them.
    pub(crate) fn payment_txid(&self) -> Option<[u8; 32]> {
        use bitcoin::hashes::Hash;
        match self {
            Self::AdmissionEffect { record, .. } => record.payment_txid(),
            Self::Authorization(_)
            | Self::FixedProposerAuthorization { .. }
            | Self::FixedPaymentAuthorization { .. } => self
                .authorization()
                .map(|signing| signing.txid.to_byte_array()),
            Self::NonceDomain(_)
            | Self::TallyCheckpoint(_)
            | Self::TallySupply(_)
            | Self::TallyPrivate(_)
            | Self::TallyMode(_) => None,
            Self::Lifecycle(record) => record.txid(),
            Self::Admission(record) => record.txid(),
            Self::FixedAct(record) => record.txid(),
            Self::SigningDelivery(record) => Some(record.txid()).filter(|txid| *txid != [0; 32]),
            Self::FixedNonce { .. }
            | Self::NonceWindow(_)
            | Self::OperatingPolicy { .. }
            | Self::FrostFormation(_)
            | Self::FrostWalletPolicy(_)
            | Self::Negotiation(_)
            | Self::WalletPolicy { .. }
            | Self::NegotiationHandoff { .. }
            | Self::Settlement(_) => None,
        }
    }
    pub(crate) fn admission_effect_txid(&self) -> Option<[u8; 32]> {
        match self {
            Self::Lifecycle(
                LifecycleJournal::Origin { txid, .. }
                | LifecycleJournal::Decline { txid, .. }
                | LifecycleJournal::Closure { txid, .. }
                | LifecycleJournal::ClosureRecorded { txid, .. }
                | LifecycleJournal::Quorum { txid }
                | LifecycleJournal::Observed { txid }
                | LifecycleJournal::BroadcastAttempt { txid, .. },
            ) => Some(*txid),
            _ => None,
        }
    }
}

/// One transaction's current consent and the furthest signing progress ever
/// observed for its inputs. A new review can restart a released payment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SigningHistory {
    pub current: ExactAuthorization,
    pub highest: super::latch::LatchState,
}

/// Lease-local index of the authenticated journal. Metadata is checked before
/// every use; successful appends update this only after their durability fence.
#[derive(Clone, Debug)]
pub(crate) struct JournalIndex {
    pub stamp: (u64, Option<crate::clock::SystemTime>),
    pub clean_length: usize,
    /// Encoded canonical checkpoint bytes, charged in addition to the tail.
    pub checkpoint_size: usize,
    pub next_sequence: u64,
    pub head: [u8; 32],
    pub torn_tail: bool,
    pub authorizations: std::collections::BTreeMap<bitcoin::Txid, SigningHistory>,
    pub pending_completion_bytes: usize,
    pub nonce_windows: super::nonce_windows::Index,
    pub nonce_domains: super::nonce_domain::Index,
    pub tally_checkpoints: super::tally_checkpoints::Index,
    pub tally_supply: super::tally_supply::Index,
    pub tally_policy: Option<Vec<u8>>,
    pub fixed_acts: super::fixed_acts::Index,
    pub signing_delivery: super::signing_delivery::Index,
    pub frost_formation: super::frost_formation::Index,
    pub lifecycle: super::lifecycle_state::LifecycleState,
    pub admission: super::orderings::admission::Index,
    pub operating_policy: Option<[u8; 32]>,
    pub negotiation: std::collections::BTreeMap<([u8; 32], u8), Vec<u8>>,
    pub wallet_policies: std::collections::BTreeMap<[u8; 32], ([u8; 32], [u8; 32])>,
    pub negotiation_handoffs: std::collections::BTreeMap<([u8; 32], u8), [u8; 32]>,
    /// S17: payments reduced to history, and those whose cleanup is pending.
    pub settlement: super::settlement::Index,
    /// `Settled` records folded from the current tail since the checkpoint.
    /// Derived, never in the snapshot; drives the rotation that reclaims
    /// settled payments' journal bytes.
    pub settled_in_tail: usize,
}

pub(crate) fn authorization_follows(old: &ExactAuthorization, new: &ExactAuthorization) -> bool {
    let mut same = old.clone();
    same.state = new.state;
    if same == *new {
        return true;
    }
    old.recovered
        && !new.recovered
        && old.terms_id.is_none()
        && old.txid == new.txid
        && old.incarnation == new.incarnation
        && old.baseline_commitment == new.baseline_commitment
        && old.outpoints.len() == new.outpoints.len()
        && old
            .outpoints
            .iter()
            .all(|input| new.outpoints.contains(input))
}

impl JournalIndex {
    pub(crate) fn authorization(&self, txid: &bitcoin::Txid) -> Option<&ExactAuthorization> {
        self.authorizations
            .get(txid)
            .map(|history| &history.current)
    }

    pub(crate) fn empty() -> Self {
        Self {
            stamp: (0, None),
            clean_length: 0,
            checkpoint_size: 0,
            next_sequence: 1,
            head: [0; 32],
            torn_tail: false,
            authorizations: Default::default(),
            pending_completion_bytes: 0,
            nonce_windows: Default::default(),
            nonce_domains: Default::default(),
            tally_checkpoints: Default::default(),
            tally_supply: Default::default(),
            tally_policy: None,
            fixed_acts: Default::default(),
            signing_delivery: Default::default(),
            frost_formation: Default::default(),
            lifecycle: Default::default(),
            admission: Default::default(),
            operating_policy: None,
            negotiation: Default::default(),
            wallet_policies: Default::default(),
            negotiation_handoffs: Default::default(),
            settlement: Default::default(),
            settled_in_tail: 0,
        }
    }
    pub(crate) fn tally_notice_reserved(&self) -> usize {
        {
            self.tally_supply.reserved()
        }
    }
    pub(crate) fn journal_bytes(&self) -> usize {
        self.clean_length + self.checkpoint_size
    }
    /// A capacity simulation copies only keys the proposed records can touch.
    /// Global reservation totals stay exact; ordinary intake does not clone the
    /// complete authorization history on every durable append.
    pub fn preview(&self, records: &[Record]) -> Self {
        if records
            .iter()
            .any(|r| matches!(r, Record::TallyMode(_)))
        {
            return self.clone();
        }
        let mut next = Self {
            stamp: self.stamp,
            clean_length: self.clean_length,
            checkpoint_size: self.checkpoint_size,
            next_sequence: self.next_sequence,
            head: self.head,
            torn_tail: self.torn_tail,
            authorizations: Default::default(),
            pending_completion_bytes: self.pending_completion_bytes,
            nonce_windows: self.nonce_windows.clone(),
            nonce_domains: self.nonce_domains.clone(),
            tally_checkpoints: self.tally_checkpoints.clone(),
            tally_supply: self.tally_supply.clone(),
            tally_policy: self.tally_policy.clone(),
            fixed_acts: self.fixed_acts.clone(),
            signing_delivery: self.signing_delivery.preview(records.iter().filter_map(
                |r| match r {
                    Record::SigningDelivery(r) => Some(r.txid()),
                    Record::Settlement(r) => Some(r.txid()),
                    _ => None,
                },
            )),
            frost_formation: self.frost_formation.clone(),
            lifecycle: self.lifecycle.clone(),
            admission: self.admission.clone(),
            operating_policy: self.operating_policy,
            negotiation: Default::default(),
            wallet_policies: self.wallet_policies.clone(),
            negotiation_handoffs: Default::default(),
            settlement: self.settlement.clone(),
            settled_in_tail: self.settled_in_tail,
        };
        for record in records {
            use bitcoin::hashes::Hash;
            let fixed_txid = match record {
                Record::FixedAct(super::fixed_acts::Record::Recovered {
                    act, prepared, ..
                }) => match prepared.as_deref() {
                    Some(super::fixed_acts::Record::Prepared { txid, .. }) => Some(*txid),
                    None => self.fixed_acts.acts.get(act).map(|a| a.txid),
                    _ => None,
                },
                // A wrapped local-decline replay must see existing consent.
                // Omitting it here would misclassify an approved fixed act as
                // unused when previewing the same transition as the real fold.
                Record::AdmissionEffect { record, .. } => record.admission_effect_txid(),
                Record::FixedAct(super::fixed_acts::Record::ClosedFilesRetired { txid }) => {
                    Some(*txid)
                }
                Record::Settlement(super::settlement::Record::Settled { txid, .. }) => Some(*txid),
                Record::Lifecycle(
                    super::proposals::LifecycleJournal::Discard { txid, .. }
                    | super::proposals::LifecycleJournal::Decline {
                        txid, local: true, ..
                    },
                ) => Some(*txid),
                Record::FixedAct(super::fixed_acts::Record::Proposer(
                    super::fixed_proposals::Record::Prepared { txid, .. },
                )) => Some(*txid),
                Record::FixedAct(super::fixed_acts::Record::Proposer(
                    super::fixed_proposals::Record::Produced { id, .. }
                    | super::fixed_proposals::Record::Recovered { id, .. }
                    | super::fixed_proposals::Record::Publication { id, .. }
                    | super::fixed_proposals::Record::Released { id, .. },
                )) => self.fixed_acts.proposers.entries.get(id).map(|p| p.txid),
                Record::FixedAct(
                    super::fixed_acts::Record::Prepared { txid, .. }
                    | super::fixed_acts::Record::Root { txid, .. },
                ) => Some(*txid),
                Record::FixedAct(
                    super::fixed_acts::Record::Signed { act, .. }
                    | super::fixed_acts::Record::Publication { act, .. }
                    | super::fixed_acts::Record::Released { act, .. },
                )
                | Record::FixedNonce { act, .. } => self.fixed_acts.acts.get(act).map(|a| a.txid),
                Record::FixedAct(super::fixed_acts::Record::Dependencies { act, .. }) => {
                    self.fixed_acts.acts.get(act).map(|a| a.txid)
                }
                Record::TallyPrivate(r) => self.fixed_acts.acts.get(&r.act()).map(|a| a.txid),
                _ => None,
            };
            if let Some(txid) = record
                .authorization()
                .map(|s| s.txid)
                .or_else(|| fixed_txid.map(bitcoin::Txid::from_byte_array))
            {
                if let Some(old) = self.authorizations.get(&txid) {
                    next.authorizations.insert(txid, old.clone());
                }
            }
            match record {
                Record::Negotiation(_) => next.negotiation = self.negotiation.clone(),
                Record::NegotiationHandoff { setup, seat, .. } => {
                    if let Some(old) = self.negotiation_handoffs.get(&(*setup, *seat)) {
                        next.negotiation_handoffs.insert((*setup, *seat), *old);
                    }
                }
                Record::WalletPolicy { policy, .. } => {
                    if let Some(old) = self.wallet_policies.get(policy) {
                        next.wallet_policies.insert(*policy, *old);
                    }
                }
                _ => {}
            }
        }
        next
    }
    pub fn frame_size(record: &Record) -> Option<usize> {
        // Journal frame header/trailer overhead is 82 bytes (without file header).
        record.encode()?.len().checked_add(82)
    }
    pub(crate) fn completion_size(exact: &ExactAuthorization) -> Option<usize> {
        if exact.state != super::latch::LatchState::Signing {
            return Some(0);
        }
        // Signing and Signed occupy one byte in the same authorization frame.
        Self::frame_size(&Record::Authorization(exact.clone()))
    }
    /// Whether a `Settled` record for `txid` folds now. Mirrors the refusals
    /// in `settle_payment`, so callers can defer without an append attempt.
    pub(crate) fn settlement_eligible(&self, txid: &[u8; 32]) -> bool {
        use super::orderings::admission::Phase;
        use bitcoin::hashes::Hash;
        let id = bitcoin::Txid::from_byte_array(*txid);
        !self.settlement.is_settled(txid)
            && (self.lifecycle.proposal(txid).is_some()
                || self.admission.primary_by_txid.contains_key(txid)
                || self.fixed_acts.payments.payments.contains_key(txid)
                || self.authorizations.contains_key(&id))
            // Unfinished admission work still owes a frame or its application.
            && !self.admission.entries.values().any(|e| {
                e.prepared.txid == *txid
                    && (e.phase == Phase::Prepared || (e.phase == Phase::Aborted && !e.cleaned))
            })
    }

    /// Fold one settlement across every per-payment reducer, on a copy. The
    /// payment keeps only its history: its approval records go too, because
    /// no record about it is accepted again and its inputs are spent at depth.
    /// Nonce-window state, act and proposer bindings and consumed txids stay.
    fn settle_payment(
        &mut self,
        txid: [u8; 32],
        history: super::settlement::History,
    ) -> Option<()> {
        use bitcoin::hashes::Hash;
        if !self.settlement_eligible(&txid) {
            return None;
        }
        let id = bitcoin::Txid::from_byte_array(txid);
        self.admission.settle(txid)?;
        self.fixed_acts.settle(txid)?;
        self.signing_delivery.settle(txid)?;
        self.lifecycle.settle(txid).ok()?;
        if let Some(old) = self.authorizations.remove(&id) {
            // A Signing latest still reserved its future Signed frame.
            self.pending_completion_bytes = self
                .pending_completion_bytes
                .checked_sub(Self::completion_size(&old.current)?)?;
        }
        self.settlement.settle(txid, history)?;
        self.settled_in_tail = self.settled_in_tail.saturating_add(1);
        Some(())
    }

    /// Files the payment holds now, captured before its `Settled` append
    /// removes the references.
    pub(crate) fn settlement_files(&self, txid: &[u8; 32]) -> super::settlement::Files {
        let mut files = super::settlement::Files::default();
        for entry in self
            .admission
            .entries
            .values()
            .filter(|e| e.prepared.txid == *txid && !e.cleaned)
        {
            files.add(&entry.prepared.bundle);
            files.owners.insert(entry.prepared.ticket);
        }
        for act in self.fixed_acts.acts.values().filter(|a| a.txid == *txid) {
            for reference in act.refs() {
                files.add(reference);
            }
            files.owners.insert(act.manifest.execution);
        }
        if let Some(payment) = self.fixed_acts.payments.payments.get(txid) {
            for reference in payment.completion.iter().chain(payment.publication.iter()) {
                files.add(reference);
            }
            files.owners.insert(payment.owner);
        }
        for proposal in self
            .fixed_acts
            .proposers
            .entries
            .values()
            .filter(|p| p.txid == *txid)
        {
            for reference in proposal.refs() {
                files.add(reference);
            }
            files.owners.insert(proposal.plan.execution);
        }
        if let Some(capacity) = self.fixed_acts.capacity.get(txid) {
            for root in capacity.roots.values() {
                files.add(&root.manifest);
                files.add(&root.evidence);
            }
            for seat in 0..capacity.members {
                files.owners.insert(capacity.owner(seat));
            }
        }
        files
    }
    fn pin_proposer_host(
        &mut self,
        authorization: &ExactAuthorization,
        binding: [u8; 32],
    ) -> Option<()> {
        use bitcoin::hashes::Hash;
        let txid = authorization.txid.to_byte_array();
        let p = self.fixed_acts.payments.payments.get_mut(&txid)?;
        if binding == [0; 32]
            || authorization.recovered
            || p.baseline != authorization.baseline_commitment
            || p.completion.is_some()
            || p.private_work_retired
            || self.fixed_acts.closed.contains(&txid)
            || p.proposer_host.is_some_and(|old| old != binding)
        {
            return None;
        }
        p.proposer_host = Some(binding);
        Some(())
    }
    pub(crate) fn refresh_delivery_candidate(&mut self, id: [u8; 32]) {
        use super::signing_delivery::Action;
        use bitcoin::hashes::Hash;
        let eligible = self.signing_delivery.episodes.get(&id).is_some_and(|e| {
            let txid = bitcoin::Txid::from_byte_array(id);
            let real = self
                .authorization(&txid)
                .is_some_and(|a| !a.recovered && a.incarnation == e.incarnation);
            let signed = self
                .authorizations
                .get(&txid)
                .is_some_and(|history| history.highest >= super::latch::LatchState::Signed);
            let state = self.lifecycle.proposal(&id);
            e.may_renew()
                && state.is_some_and(|p| {
                    !p.discarded
                        && p.incarnation == e.incarnation
                        && (e.action == Action::Decline || !p.work_closed())
                })
                && (state.is_some_and(|p| p.quorum_complete)
                    || match e.action {
                        Action::Approval => real,
                        Action::Decline => {
                            state.is_some_and(|p| p.declines.values().any(|d| d.local))
                        }
                        Action::Resume => real || signed,
                    })
        });
        if eligible {
            self.signing_delivery.renewable.insert(id);
        } else {
            self.signing_delivery.renewable.remove(&id);
        }
    }
    pub fn absorb(&mut self, record: Record) -> Option<()> {
        self.absorb_with(
            record,
            &mut Default::default(),
        )
    }

    fn absorb_with(
        &mut self,
        record: Record,
         verified: &mut super::tally_supply::VerifiedWindows,
    ) -> Option<()> {
        if let Record::TallyMode(bytes) = &record {
            let policy = crate::motion::tally_policy::Policy::decode(bytes).ok()?;
            if let Some(old) = &self.tally_policy {
                return (old == bytes).then_some(());
            }
            // Engine choice is one-way in a fresh profile. Cleanup of old
            // windows does not erase the installation/generation history.
            if self.operating_policy != Some(policy.configuration)
                || self.nonce_windows.allocation_initialized
                || !self.nonce_domains.domains.is_empty()
                || !self.fixed_acts.acts.is_empty()
                || !self.fixed_acts.proposers.entries.is_empty()
                || !self.authorizations.is_empty()
            {
                return None;
            }
            self.tally_policy = Some(bytes.clone());
            return Some(());
        }
        if let Record::TallyPrivate(value) = &record {
            return self.absorb_tally_private(value, Self::frame_size(&record)?);
        }
        if let Record::TallySupply(value) = &record {
            if let Some(current) = &self.tally_policy {
                let selected = match value {
                    super::tally_supply::Record::Generated { offer, .. } => Some(
                        crate::motion::tally_nonce::Offer::decode(offer)
                            .ok()?
                            .header
                            .policy,
                    ),
                    super::tally_supply::Record::Activated { header, .. } => Some(
                        self.tally_supply
                            .windows
                            .get(header)?
                            .decoded()
                            .ok()?
                            .header
                            .policy,
                    ),
                    _ => None,
                };
                if let Some(selected) = selected {
                    if crate::motion::tally_policy::Policy::decode(current)
                            .ok()?
                            .id()
                            .ok()?
                            != selected
                    {
                        return None;
                    }
                }
            }
            if let super::tally_supply::Record::Cleaned { header } = value {
                if self.tally_allocation_needed(self.tally_supply.windows.get(header)?.allocation) {
                    return None;
                }
            }
            return self.tally_supply.absorb_with(
                value,
                &self.nonce_windows,
                &self.tally_checkpoints,
                verified,
            );
        }
        if let Record::TallyCheckpoint(value) = &record {
            self.tally_checkpoints.absorb(value)?;
            return self
                .tally_supply
                .observe_confirmed_with(&self.tally_checkpoints, verified);
        }
        if let Record::NonceDomain(value) = &record {
            return self.nonce_domains.absorb(value);
        }
        // S17: a settled payment is history. No record writes per-payment
        // state for it again; every record before its settlement precedes it
        // in the log, so replay is unaffected.
        if record
            .payment_txid()
            .is_some_and(|txid| self.settlement.is_settled(&txid))
        {
            return None;
        }
        if let Record::Settlement(value) = &record {
            use super::settlement::Record as S;
            return match value {
                S::Settled { txid, history } => {
                    // All reducers or none: fold a copy, keep it on success.
                    let mut next = self.clone();
                    next.settle_payment(*txid, history.clone())?;
                    *self = next;
                    Some(())
                }
                S::Cleaned { txid } => self.settlement.cleaned(*txid),
            };
        }
        if let Record::SigningDelivery(value) = &record {
            use super::signing_delivery::{Record as D, Stop};
            if matches!(
                value,
                D::Broadcast { .. }
                    | D::Stopped {
                        reason: Stop::Complete,
                        ..
                    }
            ) {
                let id = value.txid();
                if !self
                    .lifecycle
                    .proposal(&id)
                    .is_some_and(|p| p.quorum_complete)
                    && self
                        .fixed_acts
                        .payments
                        .payments
                        .get(&id)
                        .is_none_or(|p| p.completion.is_none())
                {
                    return None;
                }
            }
            self.signing_delivery
                .absorb(value, Self::frame_size(&record)?)?;
            self.refresh_delivery_candidate(value.txid());
            return Some(());
        }
        if let Record::FixedPaymentAuthorization {
            authorization,
            host_binding,
        } = &record
        {
            record.encode()?;
            let mut next = self.clone();
            next.pin_proposer_host(authorization, *host_binding)?;
            next.absorb(Record::Authorization(authorization.clone()))?;
            *self = next;
            return Some(());
        }
        if let Record::FixedProposerAuthorization {
            authorization,
            prepared,
        } = &record
        {
            record.encode()?;
            if self.authorizations.contains_key(&authorization.txid) {
                return None;
            }
            let mut next = self.clone();
            let super::fixed_proposals::Record::Prepared { host_binding, .. } = prepared.as_ref()
            else {
                return None;
            };
            next.pin_proposer_host(authorization, *host_binding)?;
            next.absorb(Record::Authorization(authorization.clone()))?;
            next.absorb(Record::FixedAct(super::fixed_acts::Record::Proposer(
                *prepared.clone(),
            )))?;
            *self = next;
            return Some(());
        }

        if let Record::OperatingPolicy { configuration } = &record {
            if *configuration == [0; 32]
                || self
                    .operating_policy
                    .is_some_and(|old| old != *configuration)
            {
                return None;
            }
            self.operating_policy = Some(*configuration);
            return Some(());
        }
        if let Record::Admission(value) = &record {
            if let super::orderings::admission::Record::PeerSqlGrowthSettled { ticket, .. } = value
            {
                let entry = self.admission.get(ticket)?;
                if self
                    .lifecycle
                    .proposal(&entry.prepared.txid)
                    .is_none_or(|p| !p.quorum_complete)
                {
                    return None;
                }
            }
            return self
                .admission
                .absorb(value.clone(), Self::frame_size(&record)?);
        }
        if let Record::AdmissionEffect {
            ticket,
            record: inner,
        } = &record
        {
            let txid = inner.admission_effect_txid()?;
            self.admission
                .effect(*ticket, txid, Self::frame_size(&record)?)?;
            return self.absorb(inner.as_ref().clone());
        }

        if let Record::FrostWalletPolicy(value) = &record {
            return self.frost_formation.register(value);
        }
        if let Record::FrostFormation(value) = &record {
            return self.frost_formation.absorb(value);
        }
        if let Record::FixedAct(value) = &record {
            use super::fixed_acts::Record as F;
            use bitcoin::hashes::Hash;
            if let F::Recovered { act, prepared, .. } = value {
                let (txid, proposer, plan, authority) = match prepared.as_deref() {
                    Some(F::Prepared {
                        txid,
                        proposer,
                        plan,
                        authority,
                        payment_facts,
                        ..
                    }) => {
                        if authority.review
                            != crate::motion::sign_protocol::payment_review(*payment_facts)
                        {
                            return None;
                        }
                        (*txid, *proposer, plan.clone(), authority.clone())
                    }
                    None => {
                        let a = self.fixed_acts.acts.get(act)?;
                        (a.txid, a.proposer, a.plan.clone(), a.authority.clone())
                    }
                    _ => return None,
                };
                let payment = self.fixed_acts.payments.payments.get(&txid)?;
                let auth = self.authorization(&bitcoin::Txid::from_byte_array(txid))?;
                if payment.completion.is_some()
                    || payment.baseline != authority.baseline
                    || plan.id().ok() != Some(*act)
                    || auth.recovered
                    || auth.state == super::latch::LatchState::Released
                    || auth.baseline_commitment != authority.baseline
                    || auth.review_commitment != authority.review
                    || auth.incarnation != authority.incarnation
                {
                    return None;
                }
                let mut next = self.clone();
                // Signature evidence makes the named entries unavailable. It
                // does not synthesize an exact host-claim receipt. Conflicting
                // ownership evidence fences the entire affected local window.
                let claims = plan.claims.clone();
                let claims = {
                    let tally = match prepared.as_deref() {
                        Some(F::Prepared { tally_profile, .. }) => *tally_profile,
                        None => self.fixed_acts.acts.get(act)?.tally_profile,
                        _ => return None,
                    };
                    if tally {
                        let capacity = self.fixed_acts.capacity.get(&txid)?;
                        self.tally_plan_allocations(
                            &plan,
                            proposer,
                            capacity.wallet,
                            capacity.configuration,
                            false,
                        )?
                    } else {
                        claims
                    }
                };
                for (id, mask) in &claims {
                    if let Some(window) = next.nonce_windows.windows.get(id).cloned() {
                        if window.descriptor.scope.proposer != proposer
                            || mask & !window.descriptor.full_mask() != 0
                        {
                            return None;
                        }
                        if window.retired.is_some() {
                            continue;
                        }
                        if window.claims.iter().any(|c| {
                            c.mask & mask != 0 && (c.owner != plan.manifest || c.transcript != *act)
                        }) {
                            next.nonce_windows
                                .absorb(&super::nonce_windows::Record::Retired {
                                    window: *id,
                                    reason: super::nonce_windows::Retirement::Local,
                                })?;
                        } else {
                            let unused = mask & !window.used();
                            if unused != 0 {
                                next.nonce_windows.absorb(
                                    &super::nonce_windows::Record::Skipped {
                                        window: *id,
                                        mask: unused,
                                    },
                                )?;
                            }
                        }
                    }
                }
                next.fixed_acts.absorb(value, Self::frame_size(&record)?)?;
                let mut signed = auth.clone();
                signed.state = super::latch::LatchState::Signed;
                next.absorb(Record::Authorization(signed))?;
                *self = next;
                return Some(());
            }
            match value {
                F::Recovered { .. } => unreachable!("handled above"),
                F::ClosedFilesRetired { txid } => {
                    if self
                        .lifecycle
                        .proposal(txid)
                        .is_none_or(|p| !p.work_closed())
                    {
                        return None;
                    }
                }
                F::Capacity { txid, .. } => {
                    let p = self.fixed_acts.payments.payments.get(txid)?;
                    if self.operating_policy != Some(p.configuration) {
                        return None;
                    }
                }
                F::Root { txid, .. } => {
                    let p = self.fixed_acts.payments.payments.get(txid)?;
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(*txid))?;
                    if auth.recovered
                        || auth.state == super::latch::LatchState::Released
                        || p.completion.is_some()
                        || auth.baseline_commitment != p.baseline
                    {
                        return None;
                    }
                }
                F::Proposer(value) => {
                    use super::fixed_proposals::Record as P;
                    let (txid, authority) = match value {
                        P::Prepared {
                            txid,
                            authority,
                            host_binding,
                            ..
                        } => {
                            let payment = self.fixed_acts.payments.payments.get(txid)?;
                            if payment.completion.is_some()
                                || payment.proposer_host != Some(*host_binding)
                            {
                                return None;
                            }
                            (*txid, authority)
                        }
                        P::Produced { id, .. }
                        | P::Recovered { id, .. }
                        | P::Publication { id, .. }
                        | P::Released { id, .. } => {
                            let p = self.fixed_acts.proposers.entries.get(id)?;
                            (p.txid, &p.authority)
                        }
                    };
                    if self.fixed_acts.payments.payments.get(&txid)?.baseline != authority.baseline
                    {
                        return None;
                    }
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(txid))?;
                    if auth.recovered
                        || auth.state == super::latch::LatchState::Released
                        || auth.baseline_commitment != authority.baseline
                        || auth.review_commitment != authority.review
                        || auth.incarnation != authority.incarnation
                    {
                        return None;
                    }
                    if matches!(value, P::Publication { .. } | P::Released { .. })
                        && auth.state != super::latch::LatchState::Signed
                    {
                        return None;
                    }
                }
                F::Payment(payment) => {
                    use super::fixed_payments::Record as P;
                    match payment {
                        P::Reserved { configuration, .. }
                            if self.operating_policy != Some(*configuration) =>
                        {
                            return None
                        }
                        P::PublicWorkSettled { txid } | P::ClosedPublicSettled { txid } => {
                            let p = self.fixed_acts.payments.payments.get(txid)?;
                            if self.admission.local_actions.get(&p.owner)?.active_bytes != 0 {
                                return None;
                            }
                        }
                        _ => {}
                    }
                }
                F::Prepared {
                    tally_profile,
                    txid,
                    proposer,
                    plan,
                    payment_facts,
                    authority,
                    ..
                } => {
                    let payment = self.fixed_acts.payments.payments.get(txid)?;
                    if payment.baseline != authority.baseline || payment.completion.is_some() {
                        return None;
                    }
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(*txid))?;
                    if auth.recovered
                        || auth.state == super::latch::LatchState::Released
                        || auth.baseline_commitment != authority.baseline
                        || auth.review_commitment != authority.review
                        || auth.incarnation != authority.incarnation
                        || authority.review
                            != crate::motion::sign_protocol::payment_review(*payment_facts)
                    {
                        return None;
                    }
                    let claims = plan.claims.clone();
                    let claims = if *tally_profile {
                        let capacity = self.fixed_acts.capacity.get(txid)?;
                        self.tally_plan_allocations(
                            plan,
                            *proposer,
                            capacity.wallet,
                            capacity.configuration,
                            true,
                        )?
                    } else {
                        claims
                    };
                    for (window, mask) in &claims {
                        let w = self.nonce_windows.windows.get(window)?;
                        if w.retired.is_some()
                            || mask & w.used() != 0
                            || mask & !w.descriptor.full_mask() != 0
                            || w.descriptor.scope.proposer != *proposer
                            || self.operating_policy != Some(w.descriptor.scope.configuration)
                        {
                            return None;
                        }
                    }
                }
                F::Dependencies { act, .. } => {
                    let a = self.fixed_acts.acts.get(act)?;
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(a.txid))?;
                    if auth.recovered
                        || auth.state == super::latch::LatchState::Released
                        || auth.baseline_commitment != a.authority.baseline
                        || auth.review_commitment != a.authority.review
                        || auth.incarnation != a.authority.incarnation
                    {
                        return None;
                    }
                }
                F::Signed { act, .. } => {
                    let a = self.fixed_acts.acts.get(act)?;
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(a.txid))?;
                    if auth.recovered
                        || auth.state == super::latch::LatchState::Released
                        || auth.baseline_commitment != a.authority.baseline
                        || auth.review_commitment != a.authority.review
                        || auth.incarnation != a.authority.incarnation
                    {
                        return None;
                    }
                    if a.tally_profile && a.tally.as_ref().is_none_or(|s| !s.complete()) {
                        return None;
                    }
                    for (window, mask) in &a.native_claims()? {
                        if !self.nonce_windows.windows.get(window)?.claimed_by(
                            super::nonce_windows::Claim {
                                mask: *mask,
                                owner: a.plan.manifest,
                                transcript: *act,
                            },
                        ) {
                            return None;
                        }
                    }
                }
                F::Publication { act, .. } | F::Released { act, .. } => {
                    let a = self.fixed_acts.acts.get(act)?;
                    let auth = self.authorization(&bitcoin::Txid::from_byte_array(a.txid))?;
                    if auth.recovered
                        || auth.state != super::latch::LatchState::Signed
                        || auth.baseline_commitment != a.authority.baseline
                        || auth.review_commitment != a.authority.review
                        || auth.incarnation != a.authority.incarnation
                    {
                        return None;
                    }
                    // A result may leave only while its nonce positions still
                    // stand for this context. Recovery or reconciliation may
                    // have retired a window, or found another claim on one of
                    // its bits, after the result was saved.
                    let claims_stand = self.nonce_windows.stand_for(
                        &a.native_claims().unwrap_or_default(),
                        a.plan.manifest,
                        *act,
                    );
                    let claims_stand = if a.tally_profile {
                        self.tally_result_claims_stand(a, *act)
                    } else {
                        claims_stand
                    };
                    if matches!(value, F::Released { .. }) && !claims_stand {
                        return None;
                    }
                }
            }
            let signed = if let F::Signed { act, .. } = value {
                let txid = bitcoin::Txid::from_byte_array(self.fixed_acts.acts.get(act)?.txid);
                let mut auth = self.authorization(&txid)?.clone();
                auth.state = super::latch::LatchState::Signed;
                Some(auth)
            } else if let F::Proposer(
                super::fixed_proposals::Record::Produced { id, .. }
                | super::fixed_proposals::Record::Recovered { id, .. },
            ) = value
            {
                let txid =
                    bitcoin::Txid::from_byte_array(self.fixed_acts.proposers.entries.get(id)?.txid);
                let mut auth = self.authorization(&txid)?.clone();
                auth.state = super::latch::LatchState::Signed;
                Some(auth)
            } else {
                None
            };
            let new_publication = match value {
                F::Publication { act, artifact } => self
                    .fixed_acts
                    .acts
                    .get(act)
                    .filter(|a| a.publication.as_ref() != Some(artifact))
                    .map(|a| a.txid),
                F::Released { act, .. } => self
                    .fixed_acts
                    .acts
                    .get(act)
                    .filter(|a| a.released.is_none())
                    .map(|a| a.txid),
                F::Proposer(super::fixed_proposals::Record::Publication { id, originals }) => self
                    .fixed_acts
                    .proposers
                    .entries
                    .get(id)
                    .filter(|p| p.originals.as_ref() != Some(originals))
                    .map(|p| p.txid),
                F::Proposer(super::fixed_proposals::Record::Released { id, .. }) => self
                    .fixed_acts
                    .proposers
                    .entries
                    .get(id)
                    .filter(|p| p.released.is_none())
                    .map(|p| p.txid),
                _ => None,
            };
            self.fixed_acts.absorb(value, Self::frame_size(&record)?)?;
            if let Some(txid) = new_publication {
                self.signing_delivery.publication_changed(txid);
            }
            if let F::Payment(super::fixed_payments::Record::Reserved { txid, .. }) = value {
                if self
                    .lifecycle
                    .proposal(txid)
                    .is_some_and(|p| p.work_closed())
                {
                    self.fixed_acts.close(*txid)?;
                }
            }
            if let F::Payment(super::fixed_payments::Record::Completed { txid, .. }) = value {
                return self.absorb(Record::Lifecycle(
                    super::proposals::LifecycleJournal::Quorum { txid: *txid },
                ));
            }
            if let Some(auth) = signed {
                return self.absorb(Record::Authorization(auth));
            }
            return Some(());
        }
        if let Record::FixedNonce {
            act,
            record: window_record,
        } = &record
        {
            use bitcoin::hashes::Hash;
            let a = self.fixed_acts.acts.get(act)?;
            if self
                .fixed_acts
                .payments
                .payments
                .get(&a.txid)?
                .completion
                .is_some()
            {
                return None;
            }
            let auth = self.authorization(&bitcoin::Txid::from_byte_array(a.txid))?;
            if auth.recovered
                || auth.state == super::latch::LatchState::Released
                || auth.baseline_commitment != a.authority.baseline
                || auth.review_commitment != a.authority.review
                || auth.incarnation != a.authority.incarnation
            {
                return None;
            }
            let bytes = Self::frame_size(&record)?;
            if !self.fixed_acts.effect_allowed(*act, window_record, bytes) {
                return None;
            }
            self.nonce_windows.absorb(window_record)?;
            self.fixed_acts.charge_effect(*act, bytes, window_record);
            return Some(());
        }
        if let Record::NonceWindow(value) = &record {
            if let super::nonce_windows::Record::Cleaned { window } = value {
                if self.tally_allocation_needed(*window) {
                    return None;
                }
            }
            if let super::nonce_windows::Record::Claimed { claim, .. } = value {
                if self.fixed_acts.acts.contains_key(&claim.transcript) {
                    return None; // a fixed act must use its reserved, checked effect path
                }
            }
            return self.nonce_windows.absorb(value);
        }

        if let Record::Lifecycle(value) = &record {
            if let super::proposals::LifecycleJournal::Closure { txid, .. }
            | super::proposals::LifecycleJournal::ClosureRecorded { txid, .. }
            | super::proposals::LifecycleJournal::LocalStop { txid } = value
            {
                // A local stop (D9) frees the payment's place exactly as a
                // decline closure does, but keeps no decline delivery running.
                let stop = matches!(value, super::proposals::LifecycleJournal::LocalStop { .. });
                let mut next = self.clone();
                next.lifecycle.apply(value).ok()?;
                let payment = next.fixed_acts.payments.payments.get(txid).cloned();
                next.fixed_acts.close(*txid)?;
                next.signing_delivery.close_payment(*txid, !stop)?;
                next.refresh_delivery_candidate(*txid);
                if let Some(p) = payment.filter(|p| p.completion.is_none()) {
                    if let Some(action) = next
                        .admission
                        .local_actions
                        .get(&p.owner)
                        .filter(|a| a.active_bytes > 0)
                        .cloned()
                    {
                        next.admission.absorb(
                            super::orderings::admission::Record::LocalActionSqlSettled {
                                scope: p.owner,
                                generation: action.generation,
                                retained_bytes: 0,
                            },
                            Self::frame_size(&record)?,
                        )?;
                    }
                }
                *self = next;
                return Some(());
            }
            if let super::proposals::LifecycleJournal::Decline {
                txid, local: true, ..
            } = value
            {
                use bitcoin::hashes::Hash;
                let id = bitcoin::Txid::from_byte_array(*txid);
                // A failed allocation can precede consent. Release only this
                // unused signing reservation; the decline's delivery credit is
                // a separate obligation and must survive the same transaction.
                if !self.authorizations.contains_key(&id) {
                    if let Some(payment) = self.fixed_acts.payments.payments.get(txid) {
                        let owner = payment.owner;
                        let mut next = self.clone();
                        next.fixed_acts.discard_unapproved(*txid)?;
                        if let Some(action) = next
                            .admission
                            .local_actions
                            .get(&owner)
                            .filter(|a| a.active_bytes > 0)
                            .cloned()
                        {
                            next.admission.absorb(
                                super::orderings::admission::Record::LocalActionSqlSettled {
                                    scope: owner,
                                    generation: action.generation,
                                    retained_bytes: 0,
                                },
                                Self::frame_size(&record)?,
                            )?;
                        }
                        next.lifecycle.apply(value).ok()?;
                        next.signing_delivery.close_payment(*txid, true)?;
                        next.refresh_delivery_candidate(*txid);
                        *self = next;
                        return Some(());
                    }
                }
            }
            if let super::proposals::LifecycleJournal::Discard { txid, incarnation } = value {
                use bitcoin::hashes::Hash;
                let id = bitcoin::Txid::from_byte_array(*txid);
                if self.authorizations.contains_key(&id)
                    || self.lifecycle.proposal(txid).is_some_and(|p| {
                        p.incarnation > *incarnation
                            || p.quorum_complete
                            || p.work_closed()
                            || p.observed_broadcast
                            || p.broadcast_attempted_at.is_some()
                            || p.declines.values().any(|d| d.local)
                    })
                {
                    return None;
                }
                // Disposal, resource release and SQL-credit settlement are one
                // journal fact. A failed fold never leaves a partial refund.
                let mut next = self.clone();
                if next.fixed_acts.payments.payments.contains_key(txid) {
                    next.fixed_acts.discard_unapproved(*txid)?;
                }
                let scopes = next
                    .admission
                    .local_actions
                    .iter()
                    .filter(|(_, a)| a.txid == *txid && a.active_bytes > 0)
                    .map(|(scope, a)| (*scope, a.generation))
                    .collect::<Vec<_>>();
                for (scope, generation) in scopes {
                    next.admission.absorb(
                        super::orderings::admission::Record::LocalActionSqlSettled {
                            scope,
                            generation,
                            retained_bytes: 0,
                        },
                        Self::frame_size(&record)?,
                    )?;
                }
                next.lifecycle.apply(value).ok()?;
                next.signing_delivery.close_payment(*txid, false)?;
                *self = next;
                return Some(());
            }
            self.lifecycle.apply(value).ok()?;
            if let super::proposals::LifecycleJournal::Quorum { txid } = value {
                self.refresh_delivery_candidate(*txid);
            }
            if let super::proposals::LifecycleJournal::Observed { txid } = value {
                self.signing_delivery.observed_payment(*txid)?;
            }
            if let super::proposals::LifecycleJournal::Decline {
                txid, local: true, ..
            } = value
            {
                self.signing_delivery.close_payment(*txid, true)?;
                self.refresh_delivery_candidate(*txid);
            }
        }
        if let Record::WalletPolicy {
            policy,
            wallet,
            history,
        } = &record
        {
            if self
                .wallet_policies
                .get(policy)
                .is_some_and(|old| old != &(*wallet, *history))
            {
                return None;
            }
            self.wallet_policies.insert(*policy, (*wallet, *history));
        }
        if let Record::NegotiationHandoff {
            setup,
            seat,
            target,
        } = &record
        {
            if self
                .negotiation_handoffs
                .get(&(*setup, *seat))
                .is_some_and(|old| old != target)
            {
                return None;
            }
            self.negotiation_handoffs.insert((*setup, *seat), *target);
        }
        if let Record::Negotiation(raw) = &record {
            let wire = crate::table::negotiation::Wire::decode(raw).ok()?;
            let key = match wire {
                crate::table::negotiation::Wire::Approval { setup, seat, .. } => (setup, seat),
                crate::table::negotiation::Wire::Reject { authority, .. } => {
                    (authority.setup, authority.seat)
                }
                _ => return None,
            };
            if self.negotiation.get(&key).is_some_and(|old| old != raw) {
                return None;
            }
            self.negotiation.insert(key, raw.clone());
        }
        if let Record::Authorization(exact) = &record {
            {
                use bitcoin::hashes::Hash;
                self.lifecycle
                    .authorized(exact.txid.to_byte_array(), exact.incarnation)
                    .ok()?;
            }
            let mut highest = exact.state;
            if let Some(old) = self.authorizations.get(&exact.txid) {
                if !authorization_follows(&old.current, exact) {
                    return None;
                }
                highest = highest.max(old.highest);
                self.pending_completion_bytes = self
                    .pending_completion_bytes
                    .checked_sub(Self::completion_size(&old.current)?)?;
            }
            self.pending_completion_bytes = self
                .pending_completion_bytes
                .checked_add(Self::completion_size(exact)?)?;
            self.authorizations.insert(
                exact.txid,
                SigningHistory {
                    current: exact.clone(),
                    highest,
                },
            );
            use bitcoin::hashes::Hash;
            self.refresh_delivery_candidate(exact.txid.to_byte_array());
        }
        Some(())
    }
    fn replay(
        &mut self,
        entries: &[super::log::Entry],
    ) -> Result<(), super::orderings::LedgerError> {
        use super::orderings::LedgerError;
        // The public validation cache belongs to this synchronous replay only.
        let mut verified = super::tally_supply::VerifiedWindows::default();
        for entry in entries {
            self.absorb_with(
                Record::decode(&entry.payload).ok_or(LedgerError::Io)?,
                &mut verified,
            )
            .ok_or(LedgerError::ContextMismatch)?;
        }
        Ok(())
    }

    pub fn read(
        path: &std::path::Path,
        install: &[u8; 32],
    ) -> Result<Self, super::orderings::LedgerError> {
        use super::orderings::LedgerError;
        let bytes = crate::os::fs::read(path).map_err(|_| LedgerError::Io)?;
        let metadata = crate::os::fs::metadata(path).map_err(|_| LedgerError::Io)?;
        let parsed = super::log::parse(&bytes, install).map_err(LedgerError::Log)?;
        let mut result = Self {
            stamp: (metadata.len(), metadata.modified().ok()),
            clean_length: parsed.clean_length,
            checkpoint_size: 0,
            next_sequence: parsed.next_sequence(),
            head: parsed.head,
            torn_tail: parsed.torn_tail,
            authorizations: Default::default(),
            pending_completion_bytes: 0,
            nonce_windows: Default::default(),
            nonce_domains: Default::default(),
            tally_checkpoints: Default::default(),
            tally_supply: Default::default(),
            tally_policy: None,
            fixed_acts: Default::default(),
            signing_delivery: Default::default(),
            frost_formation: Default::default(),
            lifecycle: Default::default(),
            admission: Default::default(),
            operating_policy: None,
            negotiation: Default::default(),
            negotiation_handoffs: Default::default(),
            wallet_policies: Default::default(),
            settlement: Default::default(),
            settled_in_tail: 0,
        };
        result.replay(&parsed.entries)?;
        Ok(result)
    }

    pub(crate) fn read_checkpoint(
        layout: &crate::table::seams::StoreLayout,
        install: &[u8; 32],
        meta: super::journal_checkpoint::GenerationMeta,
    ) -> Result<Self, super::orderings::LedgerError> {
        use super::orderings::LedgerError;
        let generation = super::journal_checkpoint::read_generation(layout, install, meta)
            .map_err(|_| LedgerError::ContextMismatch)?;
        let mut result = super::journal_state::decode(&generation.snapshot)?;
        let file = crate::os::fs::metadata(&generation.tail_path).map_err(|_| LedgerError::Io)?;
        result.stamp = (file.len(), file.modified().ok());
        result.clean_length = generation.tail.clean_length;
        result.checkpoint_size = generation.snapshot.len();
        result.next_sequence = generation.tail.next_sequence();
        result.head = generation.tail.head;
        result.torn_tail = generation.tail.torn_tail;
        result.replay(&generation.tail.entries)?;
        Ok(result)
    }
}

#[cfg(test)]
mod fixed_consent_codec_tests {
    use super::*;
    use bitcoin::hashes::Hash;
    #[test]
    fn settlement_records_are_canonical_tag_28() {
        use crate::store::settlement::Record as S;
        let record = Record::Settlement(S::Cleaned { txid: [3; 32] });
        let bytes = record.encode().unwrap();
        assert_eq!(&bytes[..2], &[28, 1]);
        assert_eq!(Record::decode(&bytes), Some(record.clone()));
        for end in 0..bytes.len() {
            assert!(Record::decode(&bytes[..end]).is_none());
        }
        let mut extra = bytes.clone();
        extra.push(b' ');
        assert!(Record::decode(&extra).is_none());
        let mut older = bytes;
        older[1] = 0;
        assert!(Record::decode(&older).is_none());
        assert!(record.authorization().is_none());
        assert!(record.payment_txid().is_none());
    }

    #[test]
    fn maximum_fixed_proposer_consent_and_allocations_fit_one_atomic_frame() {
        let id = [1; 32];
        let txid = [2; 32];
        let review = crate::motion::sign_protocol::payment_review([10; 32]);
        let allocations = (1..20u8)
            .flat_map(|seat| {
                (0..4u8).map(move |window| {
                    let mut id = [7; 16];
                    id[0] = seat;
                    id[1] = window;
                    (seat, id, 255u32)
                })
            })
            .collect();
        let prepared = super::super::fixed_proposals::Record::Prepared {
            id,
            txid,
            seat: 0,
            facts: [3; 32],
            payment_facts: [10; 32],
            host_binding: [11; 32],
            authority: super::super::fixed_acts::Authority {
                baseline: [4; 32],
                review,
                incarnation: 1,
            },
            plan: super::super::signing_blobs::BlobRef {
                history: [5; 32],
                execution: id,
                kind: super::super::signing_blobs::Kind::FixedProposerPlan,
                length: 200_000,
                digest: [6; 32],
            },
            allocations,
        };
        let authorization = ExactAuthorization {
            txid: bitcoin::Txid::from_byte_array(txid),
            outpoints: (0..32)
                .map(|vout| bitcoin::OutPoint {
                    txid: bitcoin::Txid::from_byte_array([8; 32]),
                    vout,
                })
                .collect(),
            baseline_commitment: [4; 32],
            review_commitment: review,
            terms_id: Some([9; 32]),
            incarnation: 1,
            recovered: false,
            state: super::super::latch::LatchState::Signing,
        };
        let record = Record::FixedProposerAuthorization {
            authorization,
            prepared: Box::new(prepared),
        };
        let bytes = record
            .encode()
            .expect("all 76 allocations and 32 inputs must fit");
        assert!(bytes.len() <= super::super::log::MAX_PAYLOAD_BYTES);
        assert_eq!(Record::decode(&bytes), Some(record.clone()));
        for end in [0, 1, 2, 3, bytes.len() / 2, bytes.len() - 1] {
            assert!(Record::decode(&bytes[..end]).is_none());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Record::decode(&extra).is_none());
        let Record::FixedProposerAuthorization {
            mut authorization,
            prepared,
        } = record
        else {
            unreachable!()
        };
        authorization.review_commitment = [0; 32];
        assert!(Record::FixedProposerAuthorization {
            authorization,
            prepared
        }
        .encode()
        .is_none());
    }
}

#[path = "journal_tally_private.rs"]
mod tally_private_fold;
