//! Durable reducer and exclusive final decisions, independent of packet arrival order.
use super::*;
use crate::socket::seams::Entropy;
use crate::store::orderings::Ledger;
use bitcoin::secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, OnceLock};
#[path = "session_delivery.rs"]
mod delivery;
#[path = "session_storage.rs"]
mod storage;
pub(crate) use storage::StoredSnapshot;
#[path = "session_transfer.rs"]
mod transfer;

const LEASE: u64 = 7 * 24 * 3600;
const SWEEP: u64 = 6 * 3600;
const RAW_LIMIT: usize = 4 * 1024 * 1024;

/// Public evidence outcome. A certificate is retained even when later evidence conflicts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// No unanimous certificate or terminal proof is known.
    Pending,
    /// At least one authenticated seat refused this setup.
    Rejected,
    /// Exactly one unanimous public configuration certificate is known.
    Formed(Id),
    /// Incompatible authenticated evidence exists; all certificates are retained.
    Conflict,
}
/// Exact local candidate admission. Temporary absence never proves incompatibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission {
    /// The complete exact candidate passed local operational checks.
    Accepted,
    /// A required local dependency is temporarily unavailable.
    Pending,
    /// The exact final candidate cannot be operated locally.
    Incompatible,
    /// The user explicitly refused the final candidate.
    UserRefused,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Retained {
    #[serde(with = "snapshot_bytes")]
    raw: Vec<u8>,
    next: u64,
    attempts: u32,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Snapshot {
    #[serde(default)]
    retired: bool,
    #[serde(default)]
    handoff: Option<Id>,
    #[serde(default)]
    refusal_coordination: Option<Id>,
    #[serde(with = "snapshot_bytes")]
    intent: Vec<u8>,
    seat: u8,
    formation_secret: Id,
    invitation_secret: Option<Id>,
    invitation_secrets: Vec<Id>,
    root: Option<Id>,
    originals: Vec<Retained>,
    #[serde(with = "snapshot_byte_lists")]
    pending: Vec<Vec<u8>>,
    /// Derived from the authenticated receipt proofs for currently held subjects.
    #[serde(skip)]
    receipts: BTreeMap<u8, Vec<(u8, Id)>>,
    #[serde(with = "snapshot_byte_lists")]
    receipt_proofs: Vec<Vec<u8>>,
    #[serde(with = "snapshot_optional_bytes")]
    decision: Option<Vec<u8>>,
    admission: Option<Id>,
    #[serde(with = "snapshot_optional_bytes")]
    recovery: Option<Vec<u8>>,
    hold: bool,
    clock: u64,
    initial_deadline: u64,
    decision_deadline: Option<u64>,
    terminal_deadline: Option<u64>,
    retry_deadline: Option<u64>,
    publications: Vec<(u64, usize)>,
    receipt_next: u64,
    receipt_offset: usize,
    #[serde(default)]
    quota_retry: Option<u64>,
    /// Formed-table import: no formation or invitation secrets are retained.
    #[serde(default)]
    restored: bool,
    #[serde(default)]
    frost_backup_verified: bool,
    /// The configuration this seat formed. Setup ends here: the retained set is
    /// frozen and no later setup message is read, so nothing outside the
    /// members' own keys can take a formed wallet away. Absent before forming,
    /// where a refusal or a split view still stops setup as it always did.
    #[serde(default)]
    sealed: Option<Id>,
    /// A Post-quantum seat's device id, drawn from the platform CSPRNG and stored before its
    /// Offer is built (`docs/p2mr-multisig-spec.md` §4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p2mr_device: Option<[u8; 20]>,
    /// The seat's own P2MR key binding for that device id, as its custody gave it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "snapshot_optional_bytes"
    )]
    p2mr_binding: Option<Vec<u8>>,
    /// The static key's tree cache, so signing need not regenerate the tree.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "snapshot_optional_bytes"
    )]
    p2mr_cache: Option<Vec<u8>>,
}
impl Snapshot {
    fn persist(
        &mut self,
        ledger: &mut Ledger,
        revision: u64,
        decision: Option<&Wire>,
    ) -> Result<(), Error> {
        // Seal in the same write that makes the final evidence durable. This
        // applies when receiving an agreement and when restoring or approving one.
        self.try_seal()?;
        let setup = self.intent()?.intent()?.id();
        let stored = self.stored()?;
        ledger
            .commit_negotiation(setup, self.seat, revision, &stored, decision)
            .map_err(|_| Error::Storage)
    }

    fn empty(intent: &Wire, seat: u8, root: Option<Id>, now: u64) -> Self {
        Self {
            retired: false,
            handoff: None,
            refusal_coordination: None,
            intent: intent.encode(),
            seat,
            formation_secret: [0; 32],
            invitation_secret: None,
            invitation_secrets: Vec::new(),
            root,
            originals: Vec::new(),
            pending: Vec::new(),
            receipts: BTreeMap::new(),
            receipt_proofs: Vec::new(),
            decision: None,
            admission: None,
            recovery: None,
            hold: false,
            clock: now,
            initial_deadline: now,
            decision_deadline: None,
            terminal_deadline: None,
            retry_deadline: None,
            publications: Vec::new(),
            receipt_next: now,
            receipt_offset: 0,
            quota_retry: None,
            restored: false,
            frost_backup_verified: false,
            sealed: None,
            p2mr_device: None,
            p2mr_binding: None,
            p2mr_cache: None,
        }
    }

    fn recovered(
        intent: &Wire,
        seat: u8,
        root: Id,
        own: &Wire,
        configuration: Id,
        archive: &Wire,
        now: u64,
    ) -> Self {
        Self {
            decision: Some(own.encode()),
            admission: Some(configuration),
            recovery: Some(archive.encode()),
            decision_deadline: Some(now),
            terminal_deadline: Some(now),
            restored: true,
            ..Self::empty(intent, seat, Some(root), now)
        }
    }
    /// A signed receipt counts only for the exact subject. This seat already
    /// holds its own copy. The receipt sweep continues after repair is complete.
    fn all_seats_stored(&self, subject: Subject, members: u8) -> bool {
        (0..members).all(|seat| {
            seat == self.seat
                || self
                    .receipts
                    .get(&seat)
                    .is_some_and(|known| known.binary_search(&(subject.kind, subject.id)).is_ok())
        })
    }

    fn publication_due_at(&self, original: &Retained, wire: &Wire, members: u8) -> Option<u64> {
        let subject = wire.subject()?;
        (!wire.archive_only()
            && (original.attempts == 0 || !self.all_seats_stored(subject, members)))
        .then_some(original.next)
    }
    fn raw_bytes(&self) -> usize {
        self.originals.iter().map(|r| r.raw.len()).sum::<usize>()
            + self.pending.iter().map(Vec::len).sum::<usize>()
            + self.receipt_proofs.iter().map(Vec::len).sum::<usize>()
    }
    fn wires(&self) -> Result<Vec<Wire>, Error> {
        self.originals
            .iter()
            .map(|r| Wire::decode(&r.raw))
            .collect()
    }
    fn intent(&self) -> Result<Wire, Error> {
        Wire::decode(&self.intent)
    }
    fn lease(&self) -> u64 {
        [
            Some(self.initial_deadline),
            self.decision_deadline,
            self.terminal_deadline,
            self.retry_deadline,
        ]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(0)
    }
    fn tick(&mut self, now: u64) {
        self.clock = self.clock.max(now);
        self.publications
            .retain(|(t, _)| t.saturating_add(60) > self.clock);
    }
    fn claims(&self) -> Result<Vec<Wire>, Error> {
        Ok(self
            .wires()?
            .into_iter()
            .filter(|w| w.kind() == 1)
            .collect())
    }
    fn outcome(&self) -> Result<Outcome, Error> {
        let wires = self.wires()?;
        Self::wire_outcome(&wires)
    }
    fn wire_outcome(wires: &[Wire]) -> Result<Outcome, Error> {
        let mut slots: BTreeMap<(u8, u8, Option<u8>), BTreeSet<Id>> = BTreeMap::new();
        let mut certificates = BTreeSet::new();
        let mut rejected = false;
        let mut authorities = BTreeMap::new();
        let mut conflict = false;
        for wire in wires {
            if matches!(wire.kind(), 1..=4 | 8) {
                slots
                    .entry(wire.semantic_slot())
                    .or_default()
                    .insert(wire.subject().ok_or(Error::Malformed)?.id);
            }
            match wire {
                Wire::Reject { .. } => rejected = true,
                Wire::FrostAgreement { configuration, .. } => {
                    certificates.insert(configuration.id());
                }
                Wire::Agreement { configuration, .. } => {
                    certificates.insert(configuration.id());
                }
                Wire::Claim { core, .. } => {
                    for key in [core.coordination, core.publisher] {
                        if authorities
                            .insert(key, core.seat)
                            .is_some_and(|s| s != core.seat)
                        {
                            conflict = true;
                        }
                    }
                }
                _ => {}
            }
        }
        conflict |= slots.values().any(|ids| ids.len() > 1)
            || certificates.len() > 1
            || (rejected && !certificates.is_empty());
        Ok(if conflict {
            Outcome::Conflict
        } else if rejected {
            Outcome::Rejected
        } else if let Some(id) = certificates.first() {
            Outcome::Formed(*id)
        } else {
            Outcome::Pending
        })
    }
    fn permits_refusal_owner(&self) -> Result<bool, Error> {
        match self.outcome()? {
            Outcome::Rejected => Ok(true),
            Outcome::Conflict => Ok(self.intent()?.intent()?.choice.frost()),
            _ => Ok(false),
        }
    }
    /// The configuration this retained set forms for this seat, if setup is over.
    ///
    /// Three facts together: the retained evidence reduces to exactly one
    /// certificate, that certificate is retained in full, and this seat's own
    /// protected decision approves it. The certificate itself carries every
    /// seat's approval, so nothing here rests on arrival order.
    fn seal_candidate(&self, decision: Option<&Vec<u8>>) -> Result<Option<Id>, Error> {
        let Outcome::Formed(id) = self.outcome()? else {
            return Ok(None);
        };
        let Some(raw) = decision else {
            return Ok(None);
        };
        let own = Wire::decode(raw)?;
        if !matches!(&own, Wire::Approval { configuration, .. } if *configuration == id)
            && own.frost_final_approval().map(|(_, c)| c) != Some(id)
        {
            return Ok(None);
        }
        Ok(self
            .wires()?
            .iter()
            .any(|w| w.archive_configuration().is_ok_and(|c| c.id() == id))
            .then_some(id))
    }
    /// A proof signed by a claim this seat no longer retains cannot be checked
    /// again. Drop it here rather than at the next open, where the cache check
    /// would refuse the whole store.
    fn prune_receipt_proofs(&mut self) -> Result<(), Error> {
        let intent = self.intent()?;
        let claims = self.claims()?;
        let kept = core::mem::take(&mut self.receipt_proofs)
            .into_iter()
            .filter(|raw| Wire::decode(raw).is_ok_and(|wire| wire.verify(&intent, &claims).is_ok()))
            .collect();
        self.receipt_proofs = kept;
        self.refresh_receipts()
    }
    /// End setup at the first commit that forms this seat. From here the
    /// retained set never grows again, so every value derived from it — the
    /// outcome, the selected configuration, the FROST share and scope, the
    /// agreed operating limits, recovery export — is fixed at what it was.
    fn try_seal(&mut self) -> Result<(), Error> {
        if self.sealed.is_some() {
            return Ok(());
        }
        let Some(id) = self.seal_candidate(self.decision.as_ref())? else {
            return Ok(());
        };
        self.sealed = Some(id);
        self.hold = false;
        self.pending.clear();
        self.prune_receipt_proofs()
    }
    fn remember(&mut self, wire: &Wire) -> Result<bool, Error> {
        let subject = wire.subject().ok_or(Error::Malformed)?;
        let wires = self.wires()?;
        if wires.iter().any(|w| w.subject() == Some(subject)) {
            return Ok(false);
        }
        let cap = if matches!(wire.kind(), 0 | 5) { 1 } else { 2 };
        if wires
            .iter()
            .filter(|w| w.semantic_slot() == wire.semantic_slot())
            .count()
            >= cap
        {
            return Err(Error::Bounds);
        }
        let raw = wire.encode();
        if self.raw_bytes() + raw.len() > RAW_LIMIT {
            return Err(Error::Bounds);
        }
        self.originals.push(Retained {
            raw,
            next: self.clock,
            attempts: 0,
        });
        Ok(true)
    }
    fn assemble_agreements(&mut self) -> Result<(), Error> {
        self.assemble_retained()?;
        self.try_seal()
    }
    fn assemble_retained(&mut self) -> Result<(), Error> {
        let intent = self.intent()?;
        if intent.intent()?.choice.frost() {
            if matches!(self.outcome()?, Outcome::Conflict | Outcome::Rejected) {
                self.hold = true;
                self.terminal_deadline
                    .get_or_insert(self.clock.saturating_add(LEASE));
                return Ok(());
            }
            if let Some(archive) = frost::assemble_archive(&intent, &self.wires()?)? {
                self.remember(&archive)?;
            }
            return Ok(());
        }
        let claims = self.claims()?;
        let wires = self.wires()?;
        for wire in &wires {
            let configuration = match wire {
                Wire::Candidate { configuration, .. } => configuration.clone(),
                _ => continue,
            };
            let mut bound_claims = Vec::new();
            let mut approvals = Vec::new();
            for (seat, (c, _)) in configuration.members.iter().enumerate() {
                let claim = claims
                    .iter()
                    .find(|w| matches!(w,Wire::Claim{core,..} if core==c));
                let approval=wires.iter().find(|w|matches!(w,Wire::Approval{seat:s,claim,configuration:id,..} if *s as usize==seat && *claim==c.id() && *id==configuration.id()));
                if let (Some(claim), Some(approval)) = (claim, approval) {
                    bound_claims.push(claim.clone());
                    approvals.push(approval.clone());
                }
            }
            if approvals.len() != configuration.members.len() {
                continue;
            }
            let agreement = Wire::Agreement {
                intent: Box::new(intent.clone()),
                configuration,
                claims: bound_claims,
                approvals,
                candidate: Box::new(wire.clone()),
            };
            agreement.verify(&intent, &[])?;
            self.remember(&agreement)?;
        }
        let terminal = !matches!(self.outcome()?, Outcome::Pending);
        if terminal && self.terminal_deadline.is_none() {
            self.terminal_deadline = Some(self.clock.saturating_add(LEASE));
        }
        if matches!(self.outcome()?, Outcome::Rejected | Outcome::Conflict) {
            self.hold = true;
        }
        Ok(())
    }
    fn intake(&mut self, wire: &Wire) -> Result<bool, Error> {
        if self.sealed.is_some() {
            return self.intake_sealed(wire);
        }
        let intent = self.intent()?;
        if wire.kind() == 0 && wire.subject() != intent.subject() {
            return Err(Error::Unauthorized);
        }
        wire.verify(&intent, &self.claims()?)?;
        if wire.kind() == 6 {
            return self.record_receipt(wire, false);
        }
        let changed = self.remember(wire)?;
        if changed {
            self.receipt_offset = 0;
            self.receipt_next = self.receipt_next.min(self.clock);
            self.assemble_agreements()?;
            self.refresh_receipts()?;
        }
        if !changed {
            self.receipt_next = self.receipt_next.min(self.clock);
        }
        Ok(changed)
    }
    /// Setup has ended at this seat. Two kinds of message are still taken, and
    /// neither can change what the wallet is: an acknowledgement, which only
    /// records that a peer holds what this seat holds, and an Offer that the
    /// certificate itself names for a seat whose offer slot is still empty.
    /// Everything else is not read at all. No message, however malformed, can
    /// make this return an error, so no setup message can fail a turn.
    fn intake_sealed(&mut self, wire: &Wire) -> Result<bool, Error> {
        let named_offer = self.missing_certified_offer(wire)?;
        if wire.kind() != 6 && !named_offer {
            return Ok(false);
        }
        if wire.verify(&self.intent()?, &self.claims()?).is_err() {
            return Ok(false);
        }
        if !named_offer {
            return self.record_receipt(wire, true);
        }
        // A seat whose store was rolled back recomputes its admission from the
        // offers, and the certificate may have completed before they arrived.
        let changed = matches!(self.remember(wire), Ok(true));
        if changed {
            self.receipt_offset = 0;
            self.receipt_next = self.receipt_next.min(self.clock);
            self.refresh_receipts()?;
        }
        Ok(changed)
    }
    /// An Offer the retained candidate lists by identity, for a seat that holds
    /// none. The certificate already commits to it, so it adds no decision and
    /// cannot create a conflict: its slot is empty.
    fn missing_certified_offer(&self, wire: &Wire) -> Result<bool, Error> {
        if !matches!(wire, Wire::Offer { .. }) {
            return Ok(false);
        }
        let subject = wire.subject().ok_or(Error::Malformed)?;
        let wires = self.wires()?;
        let named = wires
            .iter()
            .any(|w| matches!(w, Wire::Candidate { offers, .. } if offers.contains(&subject.id)));
        let filled = wires
            .iter()
            .any(|w| w.kind() == 2 && w.semantic_slot() == wire.semantic_slot());
        Ok(named && !filled)
    }
    /// Record an acknowledgement. After the seal a proof is kept only when it
    /// teaches something new, so what is kept is bounded by the members times
    /// the frozen set, and running out of room drops the proof instead of
    /// failing.
    fn record_receipt(&mut self, wire: &Wire, sealed: bool) -> Result<bool, Error> {
        let held = self.wires()?.iter().filter_map(Wire::subject).collect();
        self.record_receipt_for(wire, sealed, &held)
    }

    fn record_receipt_for(
        &mut self,
        wire: &Wire,
        sealed: bool,
        held: &BTreeSet<Subject>,
    ) -> Result<bool, Error> {
        let Wire::Receipt {
            authority,
            subjects,
            ..
        } = wire
        else {
            return Err(Error::Malformed);
        };
        if subjects.is_empty() {
            return Ok(false);
        }
        let mut known = self
            .receipts
            .get(&authority.seat)
            .cloned()
            .unwrap_or_default();
        let before = known.len();
        for subject in subjects {
            if held.contains(subject) && !known.contains(&(subject.kind, subject.id)) {
                known.push((subject.kind, subject.id));
            }
        }
        known.sort();
        let changed = known.len() != before;
        let raw = wire.encode();
        // Keep the signed proof when it precedes its original, without
        // expanding the snapshot's derived cache with arbitrary unknown IDs.
        // A sealed set never grows, so a proof naming what it lacks never
        // becomes useful there.
        let retain = !self.receipt_proofs.contains(&raw)
            && (changed || (!sealed && subjects.iter().any(|subject| !held.contains(subject))));
        if retain && self.raw_bytes() + raw.len() > RAW_LIMIT {
            return if sealed {
                Ok(false)
            } else {
                Err(Error::Bounds)
            };
        }
        if changed {
            self.receipts.insert(authority.seat, known);
        }
        if retain {
            self.receipt_proofs.push(raw);
        }
        Ok(changed || retain)
    }
    fn refresh_receipts(&mut self) -> Result<(), Error> {
        let held = self
            .wires()?
            .iter()
            .filter_map(Wire::subject)
            .collect::<BTreeSet<_>>();
        let mut knowledge: BTreeMap<u8, BTreeSet<(u8, Id)>> = BTreeMap::new();
        for raw in &self.receipt_proofs {
            let Wire::Receipt {
                authority,
                subjects,
                ..
            } = Wire::decode(raw)?
            else {
                return Err(Error::Storage);
            };
            for subject in subjects
                .into_iter()
                .filter(|subject| held.contains(subject))
            {
                knowledge
                    .entry(authority.seat)
                    .or_default()
                    .insert((subject.kind, subject.id));
            }
        }
        self.receipts = knowledge
            .into_iter()
            .map(|(seat, subjects)| (seat, subjects.into_iter().collect()))
            .collect();
        Ok(())
    }
    fn queue(&mut self, wire: &Wire) -> Result<(), Error> {
        let raw = wire.encode();
        if self.pending.contains(&raw) {
            return Ok(());
        }
        let count = self
            .pending
            .iter()
            .filter_map(|raw| Wire::decode(raw).ok())
            .filter(|w| w.semantic_slot() == wire.semantic_slot())
            .count();
        if count >= 2
            || self.raw_bytes() + raw.len() > RAW_LIMIT
            || raw.len() + self.pending.iter().map(Vec::len).sum::<usize>() > 65536
        {
            return Err(Error::Bounds);
        }
        self.pending.push(raw);
        Ok(())
    }
    fn drain_pending(&mut self) -> Result<(), Error> {
        loop {
            let pending = core::mem::take(&mut self.pending);
            let mut progressed = false;
            for raw in pending {
                let wire = Wire::decode(&raw)?;
                match self.intake(&wire) {
                    Ok(_) => progressed = true,
                    Err(Error::Dependency) => self.pending.push(raw),
                    Err(Error::Bounds) => self.pending.push(raw),
                    Err(_) => {}
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }
}
/// One bounded interpretation of the retained public bytes. This is not a
/// decision, lease or authorization, and is never persisted or restored.
struct OriginalProjection {
    // Exact ordered records, bounded by the same public-input ceiling as the
    // session. No scheduling, receipt, decision or private fields are copied.
    raw: Vec<Box<[u8]>>,
    intent: Box<[u8]>,
    selection: OnceLock<Result<Selection, Error>>,
    digest: Id,
    wires: Vec<Wire>,
    outcome: Result<Outcome, Error>,
}

/// Exact current public bytes observed while this session is immutably borrowed.
/// The borrow prevents mutations between derived reads. This is neither a cached
/// review nor permission: receipts, decisions, clocks and ownership stay live.
pub(super) struct OriginalsRead<'a> {
    session: &'a Session,
    projection: Arc<OriginalProjection>,
}
impl OriginalsRead<'_> {
    pub(super) fn outcome(&self) -> Result<Outcome, Error> {
        self.projection.outcome
    }
    pub(super) fn digest(&self) -> Id {
        self.projection.digest
    }
    pub(super) fn wires(&self) -> &[Wire] {
        &self.projection.wires
    }
    pub(super) fn agreement_receipts(&self) -> Result<(usize, bool), Error> {
        let Outcome::Formed(exact) = self.outcome()? else {
            return Ok((0, false));
        };
        let intent = self.session.intent()?;
        let ic = intent.intent()?;
        let kind = if ic.choice.frost() {
            9
        } else {
            7
        };
        let has = |seat| {
            self.session
                .state
                .receipts
                .get(&seat)
                .is_some_and(|known| known.contains(&(kind, exact)))
        };
        Ok((
            (0..ic.members).filter(|seat| has(*seat)).count(),
            has(self.session.seat()),
        ))
    }
}

/// An exclusive local owner, mutated only by successful durable transitions.
/// The passing of time is not one: the clock moves here in memory, and is
/// written with the next transition or when it passes the lease
/// ([`Session::commit_turn`]).
pub(crate) struct Session {
    state: Snapshot,
    revision: u64,
    transfer_pending: bool,
    original_projection: RefCell<Option<Arc<OriginalProjection>>>,
}
impl Session {
    fn require_unused_store(ledger: &Ledger) -> Result<(), Error> {
        if ledger
            .negotiation_snapshot()
            .map_err(|_| Error::Storage)?
            .is_some()
            || ledger
                .has_negotiation_decision()
                .map_err(|_| Error::Storage)?
            || ledger
                .formation_context()
                .map_err(|_| Error::Storage)?
                .is_some()
        {
            return Err(Error::Storage);
        }
        Ok(())
    }

    fn install(
        ledger: &mut Ledger,
        mut state: Snapshot,
        decision: Option<&Wire>,
    ) -> Result<Self, Error> {
        state.persist(ledger, 0, decision)?;
        Ok(Self {
            state,
            revision: 1,
            transfer_pending: false,
            original_projection: RefCell::default(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn start(
        ledger: &mut Ledger,
        intent: Wire,
        seat: u8,
        formation_secret: Id,
        invitation_secret: Option<SecretKey>,
        invitation_secrets: Vec<SecretKey>,
        root: Option<Id>,
        now: u64,
    ) -> Result<Self, Error> {
        intent.verify(&intent, &[])?;
        let core = intent.intent()?;
        if seat >= core.members
            || formation_commitment(&formation_secret) != core.nonce
            || root.is_some_and(|r| root_commitment(&r) != core.root_commitment)
        {
            return Err(Error::Unauthorized);
        }
        if seat != 0 {
            PrivateInvitation::new(
                intent.clone(),
                seat,
                invitation_secret.ok_or(Error::Unauthorized)?,
                formation_secret,
            )?;
        }
        if seat == 0
            && (invitation_secrets
                .iter()
                .map(public_key)
                .collect::<Vec<_>>()
                != core.invitations
                || root.is_none())
        {
            return Err(Error::Unauthorized);
        }
        Self::require_unused_store(ledger)?;
        let mut state = Snapshot {
            formation_secret,
            invitation_secret: invitation_secret.map(|s| s.secret_bytes()),
            invitation_secrets: invitation_secrets
                .iter()
                .map(SecretKey::secret_bytes)
                .collect(),
            initial_deadline: now.saturating_add(LEASE),
            ..Snapshot::empty(&intent, seat, root, now)
        };
        state.remember(&intent)?;
        Self::install(ledger, state, None)
    }
    /// Install a formed table from a public recovery archive.
    ///
    /// The archive must carry the Candidate so every seat can open its
    /// table-root box. Formation and invitation secrets are not required
    /// and are not stored.
    pub(crate) fn restore(
        ledger: &mut Ledger,
        archive: Wire,
        seat: u8,
        coordination: &SecretKey,
        now: u64,
    ) -> Result<Self, Error> {
        archive.verify(&archive, &[])?;
        let Wire::Agreement {
            intent,
            configuration,
            claims,
            approvals,
            candidate,
        } = &archive
        else {
            return Err(Error::Malformed);
        };
        let core = intent.intent()?;
        if seat >= core.members
            || configuration.members[seat as usize].0.coordination != public_key(coordination)
        {
            return Err(Error::Unauthorized);
        }
        let root = carrier::open_root(intent, candidate, seat, coordination)?;
        Self::require_unused_store(ledger)?;
        let own = approvals.get(seat as usize).ok_or(Error::Malformed)?;
        if !matches!(own, Wire::Approval { seat: s, configuration: id, .. } if *s == seat && *id == configuration.id())
        {
            return Err(Error::Unauthorized);
        }
        let mut state =
            Snapshot::recovered(intent, seat, root, own, configuration.id(), &archive, now);
        state.remember(intent)?;
        for claim in claims {
            state.remember(claim)?;
        }
        state.remember(candidate)?;
        for approval in approvals {
            state.remember(approval)?;
        }
        state.remember(&archive)?;
        Self::install(ledger, state, Some(own))
    }
    pub(crate) fn reopen(ledger: &mut Ledger) -> Result<Option<Self>, Error> {
        let Some((setup, seat, revision, bytes)) =
            ledger.negotiation_snapshot().map_err(|_| Error::Storage)?
        else {
            if ledger
                .has_negotiation_decision()
                .map_err(|_| Error::Storage)?
            {
                return Err(Error::Storage);
            }
            return Ok(None);
        };
        let mut state: Snapshot = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        let intent = state.intent()?;
        if setup != intent.intent()?.id()
            || seat != state.seat
            || (!state.restored
                && formation_commitment(&state.formation_secret) != intent.intent()?.nonce)
            || (state.restored && state.recovery.is_none())
            || state.raw_bytes() > RAW_LIMIT
            || state.pending.iter().map(Vec::len).sum::<usize>() > 65536
        {
            return Err(Error::Storage);
        }
        let originals = state.wires()?;
        let claims: Vec<_> = originals
            .iter()
            .filter(|w| w.kind() == 1)
            .cloned()
            .collect();
        let verified = roundtable_core::negotiation::messages::VerifiedSetup::new(
            &intent, &claims,
        )?;
        for wire in &originals {
            verified.verify(wire)?;
        }
        if state.root.is_some_and(|r| {
            root_commitment(&r) != intent.intent().expect("verified intent").root_commitment
        }) {
            return Err(Error::Storage);
        }
        let protected = ledger
            .negotiation_decision(setup, seat)
            .map_err(|_| Error::Storage)?;
        for raw in &state.receipt_proofs {
            let wire = Wire::decode(raw)?;
            if wire.kind() != 6 {
                return Err(Error::Storage);
            }
            verified.verify(&wire)?;
        }
        state.refresh_receipts()?;
        if state.decision.is_some() && state.decision != protected {
            return Err(Error::Storage);
        }
        let mut result = Self {
            state,
            revision,
            transfer_pending: false,
            original_projection: RefCell::default(),
        };
        result.resume_refusal_transfer(ledger)?;
        if let Some(target) = ledger
            .negotiation_handoff(setup, seat)
            .map_err(|_| Error::Storage)?
        {
            if result.state.handoff.is_some_and(|old| old != target) {
                return Err(Error::Storage);
            }
            let mut next = result.state.clone();
            next.retired = true;
            next.handoff = Some(target);
            result.commit(ledger, next, None)?;
        } else if result.state.retired || result.state.handoff.is_some() {
            return Err(Error::Storage);
        }
        if protected != result.state.decision {
            let mut next = result.state.clone();
            let wire = Wire::decode(protected.as_ref().ok_or(Error::Storage)?)?;
            wire.verify(&intent, &claims)?;
            next.decision = protected;
            next.decision_deadline
                .get_or_insert(next.clock.saturating_add(LEASE));
            next.intake(&wire)?;
            // A recovered approval needs fresh local admission and recovery checks.
            next.admission = None;
            next.recovery = None;
            result.commit(ledger, next, None)?;
        }
        if intent.intent()?.choice.frost() {
            let backup = ledger
                .frost_formation_load(setup, seat, crate::store::frost_formation::BACKUP_VERIFIED)
                .map_err(|_| Error::Storage)?;
            if result.state.frost_backup_verified && backup.is_none() {
                return Err(Error::Storage);
            }
            if let Some(raw) = backup {
                // A protected backup often holds the same archive just verified above.
                // Its configuration ID alone does not identify its proofs.
                let decoded;
                let archive = if let Some(wire) = originals
                    .iter()
                    .find(|w| matches!(w, Wire::FrostAgreement { .. }) && w.encode() == raw)
                {
                    wire
                } else {
                    decoded = Wire::decode(&raw)?;
                    decoded.verify(&decoded, &[])?;
                    &decoded
                };
                let Wire::FrostAgreement {
                    intent: archived_intent,
                    configuration,
                    claims,
                    artifacts,
                } = archive
                else {
                    return Err(Error::Storage);
                };
                if archived_intent.intent()?.id() != setup
                    || !artifacts.iter().any(|w| {
                        w.frost_final_approval() == Some((seat, configuration.id()))
                            && Some(w.encode()) == result.state.decision
                    })
                {
                    return Err(Error::Storage);
                }
                let mut next = result.state.clone();
                for w in claims
                    .iter()
                    .chain(artifacts.iter())
                    .chain(std::iter::once(archive))
                {
                    let encoded = w.encode();
                    if !next.originals.iter().any(|r| r.raw == encoded) {
                        next.remember(w)?;
                    }
                }
                next.recovery = Some(raw);
                next.frost_backup_verified = true;
                if next != result.state || next.sealed.is_none() {
                    result.commit(ledger, next, None)?;
                }
            }
        }
        Ok(Some(result))
    }
    fn commit(
        &mut self,
        ledger: &mut Ledger,
        mut next: Snapshot,
        decision: Option<&Wire>,
    ) -> Result<(), Error> {
        next.persist(ledger, self.revision, decision)?;
        self.state = next;
        self.revision += 1;
        Ok(())
    }
    pub(crate) fn intent(&self) -> Result<Wire, Error> {
        self.state.intent()
    }
    pub(crate) fn seat(&self) -> u8 {
        self.state.seat
    }
    /// The configuration this seat formed, once setup has ended here.
    pub(crate) fn sealed(&self) -> Option<Id> {
        self.state.sealed
    }
    pub(crate) fn is_restored(&self) -> bool {
        self.state.restored
    }
    pub(crate) fn admission(&self) -> Option<Id> {
        self.state.admission
    }
    pub(crate) fn root(&self) -> Option<Id> {
        self.state.root
    }
    pub(crate) fn outcome(&self) -> Result<Outcome, Error> {
        self.project_originals()?.outcome
    }
    pub(crate) fn decided(&self) -> bool {
        self.state.decision.is_some()
    }
    pub(crate) fn approved(&self) -> bool {
        self.state
            .decision
            .as_ref()
            .and_then(|b| Wire::decode(b).ok())
            .is_some_and(|w| w.kind() == 4 || w.frost_final_approval().is_some())
    }
    pub(crate) fn retain_refusal_owner(
        &mut self,
        ledger: &mut Ledger,
        key: &SecretKey,
    ) -> Result<(), Error> {
        if self.outcome()? != Outcome::Rejected {
            return Err(Error::Decision);
        }
        if let Some(old) = self.state.refusal_coordination {
            return if old == key.secret_bytes() {
                Ok(())
            } else {
                Err(Error::Storage)
            };
        }
        let mut next = self.state.clone();
        next.refusal_coordination = Some(key.secret_bytes());
        self.commit(ledger, next, None)
    }
    pub(crate) fn originals(&self) -> Result<Vec<Wire>, Error> {
        Ok(self.project_originals()?.wires.clone())
    }
    pub(super) fn observe_originals(&self) -> Result<OriginalsRead<'_>, Error> {
        Ok(OriginalsRead {
            session: self,
            projection: self.project_originals()?,
        })
    }
    fn project_originals(&self) -> Result<Arc<OriginalProjection>, Error> {
        // Time, delivery receipts and local decisions remain live reads. Only
        // exact public bytes and their interpretation are retained. Comparing
        // each ordered record preserves count, lengths and boundaries as well
        // as contents, including before formation is sealed.
        if let Some(held) = self.original_projection.borrow().as_ref() {
            if held.intent.as_ref() == self.state.intent.as_slice()
                && held.raw.iter().map(|raw| raw.as_ref()).eq(self
                    .state
                    .originals
                    .iter()
                    .map(|retained| retained.raw.as_slice()))
            {
                return Ok(held.clone());
            }
        }
        // Discard the previous entry before parsing or copying changed input.
        // Intake/reopen already enforce RAW_LIMIT; keep this allocation bound
        // explicit even if an invalid in-memory state reaches the read model.
        *self.original_projection.borrow_mut() = None;
        let size = self
            .state
            .originals
            .iter()
            .try_fold(0usize, |size, retained| {
                size.checked_add(retained.raw.len()).ok_or(Error::Bounds)
            })?;
        if size > RAW_LIMIT || self.state.intent.len() > RAW_LIMIT {
            return Err(Error::Bounds);
        }
        let wires = self.state.wires()?;
        let projection = Arc::new(OriginalProjection {
            intent: self.state.intent.clone().into_boxed_slice(),
            selection: OnceLock::new(),
            raw: self
                .state
                .originals
                .iter()
                .map(|retained| retained.raw.clone().into_boxed_slice())
                .collect(),
            digest: self.originals_digest(),
            outcome: Snapshot::wire_outcome(&wires),
            wires,
        });
        *self.original_projection.borrow_mut() = Some(projection.clone());
        Ok(projection)
    }
    /// A digest of the retained originals' exact bytes, which changes
    /// whenever they do.
    pub(crate) fn originals_digest(&self) -> Id {
        use bitcoin::hashes::{sha256, Hash, HashEngine};
        let mut engine = sha256::Hash::engine();
        for retained in &self.state.originals {
            engine.input(&(retained.raw.len() as u64).to_be_bytes());
            engine.input(&retained.raw);
        }
        sha256::Hash::from_engine(engine).to_byte_array()
    }
    pub(crate) fn agreement_receipts(&self) -> Result<(usize, bool), Error> {
        self.observe_originals()?.agreement_receipts()
    }
    pub(crate) fn service_deadline(&self) -> u64 {
        self.state.lease()
    }
    pub(crate) fn service_active(&self, now: u64) -> bool {
        self.delivery_allowed(now, None)
    }
    /// Visible work may outlive a background lease, but never a retired or
    /// transferring owner. The extra authority is ephemeral and not journaled.
    pub(crate) fn delivery_allowed(
        &self,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
    ) -> bool {
        !self.transfer_pending
            && !self.state.retired
            && (self.state.clock.max(now) < self.state.lease()
                || (!self.state.restored
                    && foreground.is_some_and(crate::socket::hub::Authority::is_current)))
    }
    /// Take in the time. A clock set back must never revive an expiry already
    /// observed, so the moment the lease is seen to have ended is written;
    /// every other second is kept in memory until something else is written.
    pub(crate) fn observe_time(&mut self, ledger: &mut Ledger, now: u64) -> Result<(), Error> {
        if now > self.state.clock {
            let mut next = self.state.clone();
            next.tick(now);
            self.commit_turn(ledger, next, &[])?;
        }
        Ok(())
    }
    pub(crate) fn next_wake_for(
        &self,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
    ) -> Option<u64> {
        if !self.delivery_allowed(now, foreground) {
            None
        } else {
            let members = self.intent().ok()?.intent().ok()?.members;
            self.state
                .originals
                .iter()
                .filter_map(|r| {
                    self.state
                        .publication_due_at(r, &Wire::decode(&r.raw).ok()?, members)
                })
                .chain([self.state.receipt_next])
                .min()
                .map(|t| t.max(now).max(self.state.quota_retry.unwrap_or(0)))
        }
    }

    pub(crate) fn channels(&self) -> Result<carrier::Channels, Error> {
        if self.state.restored {
            return Err(Error::Decision);
        }
        carrier::Channels::new(&self.intent()?, &self.state.formation_secret)
    }
    pub(crate) fn invitation(&self, seat: u8) -> Result<PrivateInvitation, Error> {
        if self.state.restored || self.state.seat != 0 || seat == 0 {
            return Err(Error::Unauthorized);
        }
        let secret = self
            .state
            .invitation_secrets
            .get(seat as usize - 1)
            .ok_or(Error::Unauthorized)?;
        PrivateInvitation::new(
            self.intent()?,
            seat,
            SecretKey::from_slice(secret).map_err(|_| Error::Storage)?,
            self.state.formation_secret,
        )
    }
    pub(crate) fn enroll(
        &mut self,
        ledger: &mut Ledger,
        coordination: &SecretKey,
        publisher: &SecretKey,
        mut offer: OfferCore,
        now: u64,
    ) -> Result<(), Error> {
        if self.state.hold || self.decided() {
            return Err(Error::Decision);
        }
        let intent = self.intent()?;
        let invitation = self
            .state
            .invitation_secret
            .map(|s| SecretKey::from_slice(&s).map_err(|_| Error::Storage))
            .transpose()?;
        let claim = sign_claim(
            &intent,
            self.seat(),
            coordination,
            publisher,
            invitation.as_ref(),
        )?;
        offer.setup = intent.intent()?.id();
        offer.seat = self.seat();
        offer.claim = claim.subject().ok_or(Error::Malformed)?.id;
        let wire = sign_offer(offer, coordination, &intent, &claim)?;
        let mut next = self.state.clone();
        next.tick(now);
        // Repeated enrollment resumes byte-identical originals; never refreeze an offer.
        for old in next
            .wires()?
            .iter()
            .filter(|w| w.seat() == Some(self.seat()) && matches!(w.kind(), 1 | 2))
        {
            let expected = if old.kind() == 1 { &claim } else { &wire };
            if old.subject() != expected.subject() {
                return Err(Error::Decision);
            }
        }
        next.intake(&claim)?;
        next.intake(&wire)?;
        next.drain_pending()?;
        self.commit(ledger, next, None)
    }
    /// This Post-quantum seat's device id, drawn and stored first if it has none, so the id
    /// is durable before any Offer is built from it.
    pub(crate) fn p2mr_device(
        &mut self,
        ledger: &mut Ledger,
        entropy: &mut impl Entropy,
        now: u64,
    ) -> Result<[u8; 20], Error> {
        if let Some(device) = self.state.p2mr_device {
            return Ok(device);
        }
        if self.state.hold || self.decided() || self.state.restored {
            return Err(Error::Decision);
        }
        let mut device = [0; 20];
        entropy.fill(&mut device).ok_or(Error::Unsupported)?;
        let mut next = self.state.clone();
        next.tick(now);
        next.p2mr_device = Some(device);
        self.commit(ledger, next, None)?;
        Ok(device)
    }
    /// This seat's stored P2MR key binding, once its custody has given it.
    pub(crate) fn p2mr_binding(&self) -> Result<Option<KeyBinding>, Error> {
        self.state
            .p2mr_binding
            .as_ref()
            .map(|raw| KeyBinding::parse(&super::codec::decode(raw, 4096)?))
            .transpose()
    }
    /// The stored tree cache of this seat's static key.
    pub(crate) fn p2mr_cache(&self) -> Option<&[u8]> {
        self.state.p2mr_cache.as_deref()
    }
    /// Store this seat's P2MR binding for its stored device id, with the static key's tree
    /// cache. A seat's binding never changes once stored.
    pub(crate) fn store_p2mr_keys(
        &mut self,
        ledger: &mut Ledger,
        binding: &KeyBinding,
        cache: Vec<u8>,
        now: u64,
    ) -> Result<(), Error> {
        let KeyBinding::P2mr { device, .. } = binding else {
            return Err(Error::Malformed);
        };
        if self.state.p2mr_device != Some(*device) {
            return Err(Error::Unauthorized);
        }
        let raw = super::codec::encode(&binding.value());
        if let Some(stored) = &self.state.p2mr_binding {
            return if *stored == raw {
                Ok(())
            } else {
                Err(Error::Decision)
            };
        }
        let mut next = self.state.clone();
        next.tick(now);
        next.p2mr_binding = Some(raw);
        next.p2mr_cache = Some(cache);
        self.commit(ledger, next, None)
    }
    pub(crate) fn receive(
        &mut self,
        ledger: &mut Ledger,
        wire: Wire,
        now: u64,
    ) -> Result<bool, Error> {
        if wire.archive_only() {
            return Err(Error::Malformed);
        }
        let mut next = self.state.clone();
        next.tick(now);
        let changed = match next.intake(&wire) {
            Ok(changed) => changed,
            Err(Error::Dependency) => {
                next.queue(&wire)?;
                false
            }
            Err(e) => return Err(e),
        };
        next.drain_pending()?;
        self.commit(ledger, next, None)?;
        Ok(changed)
    }
    pub(crate) fn selection(&self) -> Result<Selection, Error> {
        if self.state.hold {
            return Err(Error::Decision);
        }
        let originals = self.project_originals()?;
        originals
            .selection
            .get_or_init(|| {
                let of_kind = |kind| {
                    originals
                        .wires
                        .iter()
                        .filter(|w| w.kind() == kind)
                        .cloned()
                        .collect::<Vec<_>>()
                };
                select(&self.intent()?, &of_kind(1), &of_kind(2))
            })
            .clone()
    }
    pub(crate) fn candidate(&self) -> Result<Option<Wire>, Error> {
        Ok(self
            .project_originals()?
            .wires
            .iter()
            .find(|w| w.kind() == 3)
            .cloned())
    }
    pub(crate) fn propose(
        &mut self,
        ledger: &mut Ledger,
        founder: &SecretKey,
        entropy: &mut impl Entropy,
        now: u64,
    ) -> Result<Option<Wire>, Error> {
        if self.seat() != 0 || self.state.hold || self.decided() {
            return Err(Error::Decision);
        }
        if let Some(wire) = self.candidate()? {
            return Ok(Some(wire));
        }
        let selected = match self.selection()? {
            Selection::Selected(s) => s,
            _ => return Ok(None),
        };
        let intent = self.intent()?;
        let mut claims = self.state.claims()?;
        claims.sort_by_key(Wire::seat);
        let boxes = carrier::root_boxes(
            &intent,
            &claims,
            &self.root().ok_or(Error::Storage)?,
            founder,
            entropy,
        )?;
        let wire = sign_candidate(
            selected.configuration,
            selected.offers,
            boxes,
            founder,
            &intent,
        )?;
        let mut next = self.state.clone();
        next.tick(now);
        next.intake(&wire)?;
        self.commit(ledger, next, None)?;
        Ok(Some(wire))
    }
    pub(crate) fn candidate_selected(&self) -> Result<Selected, Error> {
        let selected = match self.selection()? {
            Selection::Selected(s) => s,
            Selection::Pending { .. } => return Err(Error::Dependency),
            _ => return Err(Error::Unsupported),
        };
        match self.candidate()?.ok_or(Error::Dependency)? {
            Wire::Candidate {
                configuration,
                offers,
                ..
            } if configuration == selected.configuration && offers == selected.offers => {
                Ok(selected)
            }
            _ => Err(Error::Unauthorized),
        }
    }
    pub(crate) fn admit(
        &mut self,
        ledger: &mut Ledger,
        key: &SecretKey,
        check: impl FnOnce(&Selected) -> Admission,
        now: u64,
    ) -> Result<Admission, Error> {
        let selected = self.candidate_selected()?;
        let admission = check(&selected);
        if admission != Admission::Accepted {
            return Ok(admission);
        }
        let intent = self.intent()?;
        if selected.configuration.members[self.seat() as usize]
            .0
            .coordination
            != public_key(key)
        {
            return Err(Error::Unauthorized);
        }
        let opened = carrier::open_root(
            &intent,
            &self.candidate()?.ok_or(Error::Dependency)?,
            self.seat(),
            key,
        )?;
        if self.root().is_some_and(|existing| existing != opened) {
            return Err(Error::Unauthorized);
        }
        self.record_admission(ledger, selected.configuration.id(), opened, now)?;
        Ok(admission)
    }

    fn record_admission(
        &mut self,
        ledger: &mut Ledger,
        configuration: Id,
        root: Id,
        now: u64,
    ) -> Result<(), Error> {
        ledger.ensure_usable().map_err(|_| Error::Storage)?;
        let mut next = self.state.clone();
        next.tick(now);
        next.root = Some(root);
        next.admission = Some(configuration);
        // Rechecking an admitted candidate has the same clock and lease
        // obligations as an ordinary delivery turn.
        self.commit_turn(ledger, next, &[])
    }
    pub(crate) fn approve(
        &mut self,
        ledger: &mut Ledger,
        key: &SecretKey,
        now: u64,
    ) -> Result<Wire, Error> {
        if self.state.retired {
            return Err(Error::Decision);
        }
        let selected = self.candidate_selected()?;
        let id = selected.configuration.id();
        if self.state.hold || self.state.admission != Some(id) || self.root().is_none() {
            return Err(Error::Decision);
        }
        if let Some(raw) = &self.state.decision {
            let w = Wire::decode(raw)?;
            return if matches!(&w,Wire::Approval{configuration,..} if *configuration==id) {
                Ok(w)
            } else {
                Err(Error::Decision)
            };
        }
        let claim = self
            .state
            .claims()?
            .into_iter()
            .find(|w| w.seat() == Some(self.seat()))
            .ok_or(Error::Dependency)?;
        let wire = sign_approval(id, &self.intent()?, &claim, key)?;
        let mut next = self.state.clone();
        next.tick(now);
        next.decision = Some(wire.encode());
        next.decision_deadline = Some(next.clock.saturating_add(LEASE));
        next.intake(&wire)?;
        self.commit(ledger, next, Some(&wire))?;
        Ok(wire)
    }
    fn authority(&self, key: Option<&SecretKey>) -> Result<(Authority, SecretKey), Error> {
        let setup = self.intent()?.intent()?.id();
        let seat = self.seat();
        if let Some(key) = key {
            let claim = self.state.claims()?.into_iter().find_map(|w| match w {
                Wire::Claim { core, .. }
                    if core.seat == seat && core.coordination == public_key(key) =>
                {
                    Some(core.id())
                }
                _ => None,
            });
            if claim.is_some() || (seat == 0 && public_key(key) == self.intent()?.intent()?.founder)
            {
                return Ok((
                    Authority {
                        setup,
                        seat,
                        invitation: false,
                        claim,
                    },
                    *key,
                ));
            }
        }
        let key = SecretKey::from_slice(&self.state.invitation_secret.ok_or(Error::Unauthorized)?)
            .map_err(|_| Error::Storage)?;
        Ok((
            Authority {
                setup,
                seat,
                invitation: true,
                claim: None,
            },
            key,
        ))
    }
    pub(crate) fn reject(
        &mut self,
        ledger: &mut Ledger,
        key: Option<&SecretKey>,
        reason: RejectReason,
        now: u64,
    ) -> Result<Wire, Error> {
        if self.state.retired {
            return Err(Error::Decision);
        }
        if let Some(raw) = &self.state.decision {
            let w = Wire::decode(raw)?;
            return if w.kind() == 5 {
                Ok(w)
            } else {
                Err(Error::Decision)
            };
        }
        let (authority, key) = self.authority(key)?;
        let wire = sign_reject(
            authority,
            reason,
            self.candidate()?.and_then(|w| w.subject()).map(|s| s.id),
            &key,
            &self.intent()?,
            &self.state.claims()?,
        )?;
        let mut next = self.state.clone();
        next.tick(now);
        next.decision = Some(wire.encode());
        next.decision_deadline = Some(next.clock.saturating_add(LEASE));
        next.intake(&wire)?;
        self.commit(ledger, next, Some(&wire))?;
        Ok(wire)
    }
    pub(crate) fn retry_delivery(&mut self, ledger: &mut Ledger, now: u64) -> Result<(), Error> {
        let mut next = self.state.clone();
        next.tick(now);
        next.retry_deadline = Some(next.clock.saturating_add(LEASE));
        next.receipt_next = next.clock;
        let members = self.intent()?.intent()?.members;
        for (original, wire) in next.originals.iter_mut().zip(self.state.wires()?) {
            original.next = next.clock;
            // Explicit Retry also owes one replay of a discharged original.
            if wire
                .subject()
                .is_some_and(|s| self.state.all_seats_stored(s, members))
            {
                original.attempts = 0;
            }
        }
        self.commit(ledger, next, None)
    }
    /// Reserve publication budget durably before the caller performs any relay I/O.
    #[cfg(test)]
    pub(crate) fn next_publication(
        &mut self,
        ledger: &mut Ledger,
        key: Option<&SecretKey>,
        now: u64,
        mut size: impl FnMut(&Wire) -> Result<usize, Error>,
    ) -> Result<Option<Wire>, Error> {
        self.next_publication_inner(
            ledger,
            key,
            now,
            |wire| size(wire).map(|bytes| (bytes, None)),
            false,
            None,
        )
    }
    fn next_publication_inner(
        &mut self,
        ledger: &mut Ledger,
        key: Option<&SecretKey>,
        now: u64,
        mut size: impl FnMut(
            &Wire,
        ) -> Result<
            (
                usize,
                Option<crate::store::orderings::negotiation::PendingCarrier>,
            ),
            Error,
        >,
        durable: bool,
        foreground: Option<&crate::socket::hub::Authority>,
    ) -> Result<Option<Wire>, Error> {
        let mut pending = if durable {
            self.pending_carriers(ledger)?
        } else {
            Vec::new()
        };
        let mut next = self.state.clone();
        next.tick(now);
        if !self.delivery_allowed(now, foreground) {
            self.commit_turn(ledger, next, &[])?;
            return Ok(None);
        }
        let wires = next.wires()?;
        let n = next.intent()?.intent()?.members;
        let mut indices = (0..next.originals.len())
            .filter(|i| {
                next.publication_due_at(&next.originals[*i], &wires[*i], n)
                    .is_some_and(|at| at <= next.clock)
                    && !pending
                        .iter()
                        .any(|held| held.lane == u8::from(wires[*i].control_lane()))
            })
            .collect::<Vec<_>>();
        // Refusal/approval and their authority dependencies precede policy offers.
        indices.sort_by_key(|i| {
            (
                match wires[*i].kind() {
                    5 => 0,
                    1 => 1,
                    4 => 2,
                    0 => 3,
                    3 => 4,
                    _ => 5,
                },
                next.originals[*i].next,
            )
        });
        if next.intent()?.intent()?.choice.frost()
        {
            // Every native stage is a new original in the same wire family.
            // Repeated roster forwards must not starve a newly durable round2
            // or recovery ACK. Refusal retains the highest delivery priority.
            indices.sort_by_key(|i| {
                (
                    u8::from(wires[*i].kind() != 5),
                    u8::from(next.originals[*i].attempts != 0),
                    u8::from(wires[*i].seat() != Some(next.seat)),
                    next.originals[*i].next,
                )
            });
        }
        let mut publication = None;
        if let Some(index) = indices.first().copied() {
            publication = Some((wires[index].clone(), Some(index)));
        } else if next.receipt_next <= next.clock && !pending.iter().any(|held| held.lane == 1) {
            let (authority, key) = self.authority(key)?;
            let mut subjects = wires.iter().filter_map(Wire::subject).collect::<Vec<_>>();
            subjects.sort();
            subjects.dedup();
            let offset = next.receipt_offset.min(subjects.len());
            let batch = subjects
                .iter()
                .skip(offset)
                .take(8)
                .copied()
                .collect::<Vec<_>>();
            next.receipt_offset = offset + batch.len();
            next.receipt_next = if next.receipt_offset >= subjects.len() {
                next.receipt_offset = 0;
                next.clock.saturating_add(SWEEP)
            } else {
                next.clock.saturating_add(1)
            };
            let subjects = batch;
            publication = Some((
                sign_receipt(
                    authority,
                    subjects,
                    &key,
                    &self.intent()?,
                    &self.state.claims()?,
                )?,
                None,
            ));
        }
        let Some((wire, index)) = publication else {
            self.commit_turn(ledger, next, &[])?;
            return Ok(None);
        };
        let (bytes, carrier) = size(&wire)?;
        if next.publications.len() + next.intent()?.intent()?.formation_routes.len() > 60
            || next.publications.iter().map(|(_, n)| n).sum::<usize>()
                + bytes * next.intent()?.intent()?.formation_routes.len()
                > 1024 * 1024
        {
            next.quota_retry = next
                .publications
                .iter()
                .map(|(t, _)| t.saturating_add(60))
                .min();
            next.receipt_next = self.state.receipt_next;
            next.receipt_offset = self.state.receipt_offset;
            self.commit_turn(ledger, next, &[])?;
            return Ok(None);
        }
        next.quota_retry = None;
        if wire.kind() == 6 {
            next.intake(&wire)?;
        }
        for _ in &next.intent()?.intent()?.formation_routes {
            next.publications.push((next.clock, bytes));
        }
        if let Some(index) = index {
            let subject = wire.subject().ok_or(Error::Malformed)?;
            let all = next.all_seats_stored(subject, n);
            let original = &mut next.originals[index];
            let delays = [30, 120, 600, 3600, 21600];
            let delay = if all {
                SWEEP
            } else {
                delays[(original.attempts as usize).min(4)]
            };
            original.attempts = original.attempts.saturating_add(1);
            original.next = next.clock.saturating_add(delay);
        }
        if durable {
            let carrier = carrier.ok_or(Error::Storage)?;
            if !carrier.bounded()
                || carrier.revision != self.revision + 1
                || carrier.wire != wire.encode()
                || carrier.event.len() != bytes
            {
                return Err(Error::Storage);
            }
            pending.push(carrier);
            self.commit_delivery(ledger, next, Some(&pending), &[])?;
        } else {
            self.commit(ledger, next, None)?;
        }
        Ok(Some(wire))
    }
    /// Save the public recovery archive before an application can activate funding.
    pub(crate) fn commit_recovery(
        &mut self,
        ledger: &mut Ledger,
        now: u64,
    ) -> Result<Vec<u8>, Error> {
        let id = match self.outcome()? {
            Outcome::Formed(id) => id,
            _ => return Err(Error::Decision),
        };
        if self.state.hold || self.state.admission != Some(id) || self.root().is_none() {
            return Err(Error::Decision);
        }
        let own = Wire::decode(self.state.decision.as_ref().ok_or(Error::Decision)?)?;
        if !matches!(own,Wire::Approval{configuration,..} if configuration==id)
            && own.frost_final_approval().map(|(_, c)| c) != Some(id)
        {
            return Err(Error::Decision);
        }
        let archive = self
            .state
            .wires()?
            .into_iter()
            .find(|w| w.archive_configuration().is_ok_and(|c| c.id() == id))
            .ok_or(Error::Dependency)?
            .encode();
        let mut next = self.state.clone();
        next.tick(now);
        next.recovery = Some(archive.clone());
        self.commit(ledger, next, None)?;
        Ok(archive)
    }
    pub(super) fn stored_recovery(&self) -> Result<Option<Wire>, Error> {
        self.state.recovery.as_deref().map(Wire::decode).transpose()
    }
    pub(crate) fn activated_configuration(&self) -> Result<Option<Configuration>, Error> {
        let Some(archive) = self.stored_recovery()? else {
            return Ok(None);
        };
        if self.permits_activation(&archive)? {
            Ok(Some(archive.archive_configuration()?.clone()))
        } else {
            Ok(None)
        }
    }

    /// The caller supplies the exact archive read from, or just committed to, protected recovery.
    pub(super) fn permits_activation(&self, archive: &Wire) -> Result<bool, Error> {
        if matches!(archive, Wire::FrostAgreement { .. }) && !self.state.frost_backup_verified {
            return Ok(false);
        }
        let id = archive
            .archive_configuration()
            .map_err(|_| Error::Storage)?
            .id();
        Ok(!self.state.hold
            && self.state.admission == Some(id)
            && self.outcome()? == Outcome::Formed(id))
    }
    pub(crate) fn public_agreement(&self) -> Result<Option<Vec<u8>>, Error> {
        let Some(raw) = self.state.recovery.as_ref() else {
            return Ok(None);
        };
        let agreement = Wire::decode(raw)?;
        agreement.archive_intent()?;
        agreement.verify(&agreement, &[])?;
        Ok(Some(agreement.encode()))
    }

    /// Copy the complete authenticated FROST certificate already held here.
    /// Availability is independent of current admission, custody, service and
    /// backup gates. Export never advances formation or commits recovery state.
    pub(crate) fn retained_frost_recovery(&self) -> Result<Vec<u8>, Error> {
        let intent = self.intent()?;
        let setup = intent.intent()?.id();
        let originals = self.state.wires()?;
        let mut selected: Option<Vec<u8>> = None;
        let mut retain = |archive: &Wire| -> Result<(), Error> {
            let Wire::FrostAgreement {
                intent: archived_intent,
                configuration,
                ..
            } = archive
            else {
                return Err(Error::Unsupported);
            };
            archive.verify(archive, &[])?;
            if archived_intent.intent()?.id() != setup {
                return Err(Error::Unauthorized);
            }
            if self.state.sealed.is_some_and(|id| configuration.id() != id) {
                return Err(Error::Conflict);
            }
            let raw = archive.encode();
            if selected.as_ref().is_some_and(|old| *old != raw) {
                return Err(Error::Conflict);
            }
            selected = Some(raw);
            Ok(())
        };
        // Prefer the already pinned recovery bytes, while refusing a second
        // incompatible certificate instead of choosing by arrival order.
        if let Some(raw) = &self.state.recovery {
            retain(&Wire::decode(raw)?)?;
        }
        for archive in &originals {
            if matches!(archive, Wire::FrostAgreement { .. }) {
                retain(archive)?;
            }
        }
        if let Some(raw) = selected {
            return Ok(raw);
        }
        // All signed constituents may be retained before a full archive was
        // materialized. Assembly authenticates the same complete certificate;
        // the bare ChillDKG recovery result is never a .table archive.
        let archive = frost::assemble_archive(&intent, &originals)?.ok_or(Error::Dependency)?;
        if self
            .state
            .sealed
            .is_some_and(|id| archive.archive_configuration().is_ok_and(|c| c.id() != id))
        {
            return Err(Error::Conflict);
        }
        Ok(archive.encode())
    }
}

#[cfg(test)]
#[path = "session_original_projection_tests.rs"]
mod original_projection_tests;

impl Session {
    pub(crate) fn refusal_coordination(&self) -> Result<SecretKey, Error> {
        if !self.state.permits_refusal_owner()? {
            return Err(Error::Decision);
        }
        SecretKey::from_slice(&self.state.refusal_coordination.ok_or(Error::Storage)?)
            .map_err(|_| Error::Storage)
    }
}

// Compact private storage keeps the full 4-MiB raw-evidence allowance within
// the 8-MiB snapshot ceiling. Canonical protocol bytes never pass through JSON.
mod snapshot_bytes {
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}
mod snapshot_byte_lists {
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    #[allow(clippy::ptr_arg)]
    pub fn serialize<S: Serializer>(v: &Vec<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|b| STANDARD.encode(b))
            .collect::<Vec<_>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?
            .into_iter()
            .map(|s| STANDARD.decode(s).map_err(serde::de::Error::custom))
            .collect()
    }
}
mod snapshot_optional_bytes {
    use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(|b| STANDARD.encode(b)).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(d)?
            .map(|s| STANDARD.decode(s).map_err(serde::de::Error::custom))
            .transpose()
    }
}

impl Session {
    pub(crate) fn frost_claim(
        &mut self,
        ledger: &mut Ledger,
        coordination: &SecretKey,
        publisher: &SecretKey,
        now: u64,
    ) -> Result<Wire, Error> {
        if let Some(claim) = self
            .state
            .claims()?
            .into_iter()
            .find(|w| w.seat() == Some(self.seat()))
        {
            return Ok(claim);
        }
        let invitation = self
            .state
            .invitation_secret
            .map(|b| SecretKey::from_slice(&b).map_err(|_| Error::Storage))
            .transpose()?;
        let claim = sign_claim(
            &self.intent()?,
            self.seat(),
            coordination,
            publisher,
            invitation.as_ref(),
        )?;
        self.frost_publish(ledger, claim.clone(), now)?;
        Ok(claim)
    }
    pub(crate) fn frost_publish(
        &mut self,
        ledger: &mut Ledger,
        wire: Wire,
        now: u64,
    ) -> Result<(), Error> {
        let mut next = self.state.clone();
        next.tick(now);
        next.intake(&wire)?;
        next.drain_pending()?;
        self.commit(ledger, next, None)
    }
    pub(crate) fn frost_admit(
        &mut self,
        ledger: &mut Ledger,
        configuration: Id,
        root: Id,
        now: u64,
    ) -> Result<(), Error> {
        if root_commitment(&root) != self.intent()?.intent()?.root_commitment {
            return Err(Error::Unauthorized);
        }
        self.record_admission(ledger, configuration, root, now)
    }
    pub(crate) fn frost_approve(
        &mut self,
        ledger: &mut Ledger,
        wire: Wire,
        now: u64,
    ) -> Result<(), Error> {
        let (_, id) = wire.frost_final_approval().ok_or(Error::Malformed)?;
        if self.state.hold || self.state.admission != Some(id) || self.state.root.is_none() {
            return Err(Error::Decision);
        }
        if let Some(old) = self.state.decision.as_ref() {
            return if *old == wire.encode() {
                Ok(())
            } else {
                Err(Error::Decision)
            };
        }
        let mut next = self.state.clone();
        next.tick(now);
        next.decision = Some(wire.encode());
        next.decision_deadline = Some(next.clock.saturating_add(LEASE));
        next.intake(&wire)?;
        self.commit(ledger, next, Some(&wire))
    }
    pub(crate) fn frost_backup_verified(&self) -> bool {
        self.state.frost_backup_verified
    }
    pub(crate) fn frost_mark_backup(
        &mut self,
        ledger: &mut Ledger,
        archive: &[u8],
        now: u64,
    ) -> Result<(), Error> {
        let expected = self.commit_recovery(ledger, now)?;
        if expected != archive {
            return Err(Error::Unauthorized);
        }
        let setup = self.intent()?.intent()?.id();
        ledger
            .frost_formation_save(
                setup,
                self.seat(),
                crate::store::frost_formation::BACKUP_VERIFIED,
                archive,
            )
            .map_err(|_| Error::Storage)?;
        let mut next = self.state.clone();
        next.frost_backup_verified = true;
        self.commit(ledger, next, None)
    }
}

impl Session {
    pub(crate) fn restore_frost(
        ledger: &mut Ledger,
        archive: Wire,
        seat: u8,
        coordination: &SecretKey,
        now: u64,
    ) -> Result<Self, Error> {
        archive.verify(&archive, &[])?;
        let Wire::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = &archive
        else {
            return Err(Error::Malformed);
        };
        Self::require_unused_store(ledger)?;
        let candidate = artifacts
            .iter()
            .find(|w| {
                matches!(
                    w,
                    Wire::Frost {
                        core: FrostCore {
                            action: FrostAction::Candidate { .. },
                            ..
                        },
                        ..
                    }
                )
            })
            .ok_or(Error::Dependency)?;
        let root = frost::open_root(intent, candidate, seat, coordination)?;
        let own = artifacts
            .iter()
            .find(|w| w.frost_final_approval() == Some((seat, configuration.id())))
            .ok_or(Error::Unauthorized)?;
        let mut state =
            Snapshot::recovered(intent, seat, root, own, configuration.id(), &archive, now);
        state.remember(intent)?;
        for wire in claims.iter().chain(artifacts) {
            state.remember(wire)?;
        }
        state.remember(&archive)?;
        Self::install(ledger, state, Some(own))
    }
}

#[cfg(test)]
mod storage_tests {
    use super::*;
    use crate::table::negotiation::participant::test_support::*;
    #[test]
    fn clean_frost_reopen_does_not_commit_unchanged_recovery_state() {
        let (mut participants, _) = frost::tests::ceremony("clean-reopen", 2, 2);
        let raw = frost::tests::finish_before_readback(&mut participants);
        let p = &mut participants[0];
        p.verify_frost_recovery(&raw, 140).unwrap();
        let before = p.ledger.negotiation_snapshot().unwrap().unwrap();
        let reopened = Session::reopen(&mut p.ledger).unwrap().unwrap();
        assert!(reopened.frost_backup_verified());
        assert_eq!(reopened.state.recovery.as_deref(), Some(raw.as_slice()));
        assert_eq!(p.ledger.negotiation_snapshot().unwrap().unwrap(), before);
    }

    #[test]
    fn frost_recovery_export_is_read_only_and_independent_of_local_activation_state() {
        let (mut participants, _) = frost::tests::ceremony("readonly-recovery", 2, 2);
        assert!(participants[0].export_frost_recovery(100).is_err());
        let expected = frost::tests::finish_before_readback(&mut participants);
        for participant in &mut participants {
            let persisted = participant.ledger.negotiation_snapshot().unwrap();
            let barriers = participant.ledger.barriers().count();
            let state_before = serde_json::to_vec(&participant.session.state).unwrap();
            assert!(!participant.session.frost_backup_verified());
            assert_eq!(
                participant.export_frost_recovery(u64::MAX).unwrap(),
                expected
            );
            assert_eq!(
                serde_json::to_vec(&participant.session.state).unwrap(),
                state_before
            );
            assert_eq!(
                participant.ledger.negotiation_snapshot().unwrap(),
                persisted
            );
            assert_eq!(participant.ledger.barriers().count(), barriers);

            // A local hold or absent live signing capability cannot make a
            // complete retained public certificate impossible to back up.
            participant.session.state.hold = true;
            participant.session.state.admission = None;
            participant.frost_host = None;
            assert_eq!(participant.export_frost_recovery(0).unwrap(), expected);
            assert!(participant
                .session
                .activated_configuration()
                .unwrap()
                .is_none());
            assert!(!participant.session.frost_backup_verified());
            assert_eq!(
                participant.ledger.negotiation_snapshot().unwrap(),
                persisted
            );
            assert_eq!(participant.ledger.barriers().count(), barriers);

            let mut damaged = expected.clone();
            let last = damaged.len() - 1;
            damaged[last] ^= 1;
            participant.session.state.recovery = Some(damaged);
            assert!(participant.export_frost_recovery(0).is_err());
            participant.session.state.recovery = Some(expected.clone());
            participant.session.state.sealed = Some([197; 32]);
            assert!(participant.export_frost_recovery(0).is_err());
        }
    }

    #[test]
    fn raw_evidence_ceiling_has_bounded_compact_storage() {
        #[derive(Serialize, Deserialize)]
        struct Evidence {
            #[serde(with = "snapshot_byte_lists")]
            proofs: Vec<Vec<u8>>,
        }
        let evidence = Evidence {
            proofs: vec![vec![255; 1024]; 4096],
        };
        let encoded = serde_json::to_vec(&evidence).unwrap();
        assert!(encoded.len() < 6 * 1024 * 1024);
        assert_eq!(
            serde_json::from_slice::<Evidence>(&encoded).unwrap().proofs,
            evidence.proofs
        );
    }
    #[test]
    fn reopen_derives_receipt_knowledge_only_from_authenticated_proofs() {
        let at = 1_800_460_000;
        let mut owner = Participant::found(
            &layout("delivery-receipt-cache"),
            setup(),
            key(85),
            account(86),
            at,
        )
        .unwrap();
        let intent = owner.session.intent().unwrap();
        let future = Subject {
            kind: 7,
            id: [91; 32],
        };
        let held = owner.session.state.claims().unwrap()[0].subject().unwrap();
        let receipt = sign_receipt(
            Authority {
                setup: intent.intent().unwrap().id(),
                seat: 0,
                invitation: false,
                claim: None,
            },
            vec![intent.subject().unwrap(), held, future],
            &owner.coordination,
            &intent,
            &owner.session.state.claims().unwrap(),
        )
        .unwrap();
        let mut state = owner.session.state.clone();
        assert!(state.intake(&receipt).unwrap());
        assert!(
            state.receipt_proofs.contains(&receipt.encode()),
            "signed proof survives arriving before the original"
        );
        assert!(
            !state.receipts[&0].contains(&(7, future.id)),
            "unknown IDs stay outside the bounded derived cache"
        );
        let serialized: serde_json::Value = serde_json::from_slice(&state.stored().unwrap().evidence).unwrap();
        assert!(serialized.get("receipts").is_none());
        assert!(serialized.get("receipt_proofs").is_some());
        owner.session.commit(&mut owner.ledger, state, None).unwrap();
        let mut reopened = Session::reopen(&mut owner.ledger).unwrap().unwrap();
        assert!(reopened.state.receipts[&0].contains(&(held.kind, held.id)));
        assert!(!reopened.state.receipts[&0].contains(&(7, future.id)));
        let mut forged = reopened.state.clone();
        *forged.receipt_proofs.last_mut().unwrap().last_mut().unwrap() ^= 1;
        reopened.commit(&mut owner.ledger, forged, None).unwrap();
        assert!(Session::reopen(&mut owner.ledger).is_err());
    }
    #[test]
    fn receipt_capacity_failure_cannot_leave_unproved_cached_knowledge() {
        let at = 1_800_470_000;
        let owner = Participant::found(
            &layout("delivery-receipt-capacity"),
            setup(),
            key(87),
            account(88),
            at,
        )
        .unwrap();
        let intent = owner.session.intent().unwrap();
        let receipt = sign_receipt(
            Authority {
                setup: intent.intent().unwrap().id(),
                seat: 0,
                invitation: false,
                claim: None,
            },
            vec![Subject {
                kind: 7,
                id: [93; 32],
            }],
            &owner.coordination,
            &intent,
            &owner.session.state.claims().unwrap(),
        )
        .unwrap();
        let mut state = owner.session.state.clone();
        state.pending.push(vec![0; RAW_LIMIT - state.raw_bytes()]);
        let previous = state.receipts.clone();
        assert!(matches!(state.intake(&receipt), Err(Error::Bounds)));
        assert_eq!(state.receipts, previous);
        assert!(state.receipt_proofs.is_empty());
    }
}
