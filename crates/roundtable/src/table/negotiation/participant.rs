//! Negotiated formation for locally held wallet accounts.
use super::session::Session;
use super::*;
use crate::elapsed::Deadline as NativeDeadline;
use crate::socket::hub::{Authority as CarrierAuthority, WriteClass, WritePermit, WriteState};
use crate::store::orderings::negotiation::{GrantObservation, GrantState, PendingCarrier};
use crate::table::{
    member::{AccountKey, OsEntropy, SealKey},
    runtime::{Runtime, RuntimeLink},
    seams::StoreLayout,
};
use crate::{
    socket::{
        courier::Courier, event::Window, recovery_schedule::RecoverySchedule, seams::Entropy,
    },
    store::orderings::Ledger,
    TableStream,
};
use bitcoin::secp256k1::SecretKey;
use roundtable_core::spend_verification::script::{negotiated::ThresholdPolicy, Keychain};
use std::collections::BTreeMap;
use std::time::Duration;

#[cfg(test)]
thread_local! {
    static REVIEW_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// User-selected immutable setup requirements. Private read/seat capabilities are generated locally.
#[derive(Clone, Debug)]
pub struct Setup {
    /// Fresh application wallet identity.
    pub wallet: Id,
    /// Exact chain, genesis and Signet challenge.
    pub chain: Chain,
    /// Authenticated display name.
    pub name: String,
    /// Formation and control relay URLs, in the desired order.
    pub formation_routes: Vec<String>,
    /// Formed-wallet relay URLs, in the desired order.
    pub wallet_routes: Vec<String>,
    /// Total seats including the founder.
    pub members: u8,
    /// Signatures needed to spend; formation still requires every seat.
    pub threshold: u8,
    /// Wallet profile selected at table creation.
    pub choice: Choice,
    /// Required complete transaction capacities.
    pub minimums: Minimums,
    /// Required external recipient classes.
    pub required_recipients: Vec<u8>,
}
/// Current decision and delivery facts used by the invitation journal.
pub struct InvitationStatus {
    /// Seat in the setup.
    pub seat: u8,
    /// This seat has made a final decision.
    pub decided: bool,
    /// The final decision is an approval.
    pub approved: bool,
    /// Automatic delivery is eligible in the current lease.
    pub service_active: bool,
    /// End of the current delivery lease.
    pub service_deadline: u64,
    /// Next eligible transport turn.
    pub next_wake: Option<u64>,
}
/// Public review facts. A displayed candidate is not an approval or a funding gate.
#[derive(Clone, Debug)]
pub struct Review {
    /// Seats whose authenticated receipts acknowledge a retained agreement.
    pub agreement_received: usize,
    /// This installation durably signed an agreement receipt.
    pub local_agreement_receipt: bool,
    /// Immutable setup identifier.
    pub setup: Id,
    /// This installation's seat.
    pub seat: u8,
    /// The authenticated evidence outcome.
    pub outcome: Outcome,
    /// The exact candidate, when every dependency and selection check passes.
    pub candidate: Option<Configuration>,
    /// Whether this installation has made its exclusive final decision.
    pub decided: bool,
    /// This installation's protected final decision is an approval.
    pub approved: bool,
    /// Whether the current software custody admitted this exact candidate.
    pub admitted: bool,
    /// Why this seat's account cannot operate the selected candidate, when it
    /// cannot. Reported only while the candidate stands unadmitted, which is
    /// the whole window in which the answer is of any use: before admission it
    /// says what a device would be asked to review, and after a refusal it says
    /// what refused it, including after a restart, because it is re-derived
    /// from the candidate rather than remembered.
    pub incompatibility: Option<Incompatibility>,
    /// Whether automatic negotiation transport service is currently allowed.
    pub service_active: bool,
    /// Immutable/current deliberate-retry service deadline.
    pub service_deadline: u64,
    /// Earliest next bounded work opportunity.
    pub next_wake: Option<u64>,
    /// FROST-specific cryptographic and recovery checkpoints.
    pub frost: Option<FrostFormationReview>,
    /// For a Post-quantum candidate, the first receive address of every lane in seat order,
    /// for the members to compare before approving. Empty for every other profile.
    pub first_addresses: Vec<String>,
}
struct Transport {
    opened_at: u64,
    channels: carrier::Channels,
    lanes: [Courier<TableStream, RuntimeLink>; 2],
    /// Setup and control lanes share the same relays, so finite recovery
    /// reads draw from one table-level allowance.
    recovery: RecoverySchedule,
    packets: [Option<Id>; 2],
    carriers: [CarrierAuthority; 2],
    permits: BTreeMap<(Id, usize), WritePermit>,
}
impl Transport {
    fn new(session: &Session, ledger: &Ledger, now: u64) -> Result<Self, Error> {
        let channels = session.channels()?;
        let intent = session.intent()?;
        let core = intent.intent()?;
        let routes = core.formation_routes.clone();
        let table_created = core.table_created;
        let lane = |control| {
            Courier::new(
                channels.stream(control).addressing(),
                routes.clone(),
                0,
                Window {
                    table_created,
                    backdate_margin: 7200,
                    now,
                },
            )
            .map_err(|_| Error::Malformed)
        };
        let mut lanes = [lane(false)?, lane(true)?];
        let recovery = RecoverySchedule::new_formation(now);
        let saved = session.recovery_rows(ledger)?;
        for (lane, courier) in lanes.iter_mut().enumerate() {
            courier.require_write_permits();
            let checkpoints = saved
                .iter()
                .filter(|row| row.lane as usize == lane)
                .map(|row| row.checkpoint.clone())
                .collect::<Vec<_>>();
            courier
                .enable_scoped_recovery(
                    if lane == 0 { "setup" } else { "control" },
                    &session.intent()?.intent()?.id(),
                    &checkpoints,
                    now,
                )
                .map_err(|_| Error::Storage)?;
        }
        Ok(Self {
            opened_at: now,
            channels,
            lanes,
            recovery,
            packets: [None, None],
            carriers: [CarrierAuthority::adopted(), CarrierAuthority::adopted()],
            permits: BTreeMap::new(),
        })
    }
    fn sync_pending(&mut self, pending: &[PendingCarrier]) {
        for lane in 0..2 {
            let current = pending.iter().find(|carrier| carrier.lane as usize == lane);
            if self.packets[lane] != current.map(|carrier| carrier.id) {
                self.carriers[lane].revoke();
                if let Some(id) = self.packets[lane].take() {
                    self.lanes[lane].retire_maintenance(&id);
                    self.permits.retain(|(held, _), _| *held != id);
                }
                self.carriers[lane] = CarrierAuthority::adopted();
                if let Some(carrier) = current {
                    self.lanes[lane].publish_maintenance(
                        carrier.id,
                        carrier.event.clone(),
                        0,
                        carrier.original,
                        carrier.revision,
                        carrier.expires,
                    );
                    self.packets[lane] = Some(carrier.id);
                }
            }
        }
    }
    fn revoke_carrier(&mut self, id: Id) {
        for lane in 0..2 {
            if self.packets[lane] == Some(id) {
                self.carriers[lane].revoke();
            }
        }
        for ((carrier, _), permit) in &self.permits {
            if *carrier == id {
                permit.revoke_before_start();
            }
        }
    }
    fn observe(&mut self, session: &mut Session, ledger: &mut Ledger) -> Result<(), Error> {
        for carrier in session.pending_carriers(ledger)? {
            for (route, grant) in carrier.grants.iter().enumerate() {
                if grant.state == GrantState::Reserved {
                    continue;
                }
                let observed = match self
                    .permits
                    .get(&(carrier.id, route))
                    .map(WritePermit::state)
                {
                    Some(WriteState::Flushed) => Some(GrantObservation::Flushed),
                    Some(WriteState::Accepted) => Some(GrantObservation::Accepted),
                    Some(WriteState::Refused) => Some(GrantObservation::Refused),
                    Some(WriteState::Unknown) => Some(GrantObservation::Unknown),
                    Some(WriteState::RevokedBeforeStart) => Some(GrantObservation::NotStarted),
                    None if grant.state == GrantState::Armed => Some(GrantObservation::Unknown),
                    _ => None,
                };
                if let Some(observed) = observed {
                    session.observe_carrier(ledger, carrier.id, route, grant.id, observed)?;
                }
            }
        }
        Ok(())
    }
    fn arm_ready(
        &mut self,
        session: &mut Session,
        ledger: &mut Ledger,
        now: u64,
        foreground: Option<&crate::socket::hub::Authority>,
        deadline: Option<NativeDeadline>,
    ) -> Result<(), Error> {
        for carrier in session.pending_carriers(ledger)? {
            // A foreground-reserved carrier can outlive the durable service
            // lease. Hiding must not let its later background grant inherit
            // that extra time at the codec admission boundary.
            let send_until = if foreground.is_some_and(crate::socket::hub::Authority::is_current) {
                carrier.expires
            } else {
                carrier.expires.min(session.service_deadline())
            };
            if send_until <= now {
                continue;
            }
            let lane = carrier.lane as usize;
            for (route, grant) in carrier.grants.iter().enumerate() {
                if deadline.is_some_and(|end| end.remaining().is_err()) {
                    return Ok(());
                }
                if grant.state != GrantState::Reserved {
                    continue;
                }
                let expires = NativeDeadline::after(Duration::from_secs(
                    send_until.saturating_sub(now).min(5),
                ))
                .unwrap_or_else(|_| NativeDeadline::expired());
                let expires = deadline.map_or(expires, |end| end.intersect(expires));
                let Some(permit) = self.lanes[lane].offer_write_permit(
                    carrier.id,
                    route,
                    grant.id,
                    self.carriers[lane].clone(),
                    WriteClass::NegotiationCarrier,
                    expires,
                ) else {
                    continue;
                };
                if !session.arm_carrier(ledger, carrier.id, route, grant.id, now, foreground)? {
                    permit.revoke_before_start();
                    continue;
                }
                if !permit.arm() {
                    return Err(Error::Storage);
                }
                self.lanes[lane]
                    .grant_maintenance_send(carrier.id, route as u8)
                    .map_err(|_| Error::Storage)?;
                if !self.lanes[lane].attach_write_permit(carrier.id, route, permit.clone()) {
                    return Err(Error::Storage);
                }
                self.permits.insert((carrier.id, route), permit);
            }
        }
        Ok(())
    }
}
impl Drop for Transport {
    fn drop(&mut self) {
        for carrier in &self.carriers {
            carrier.revoke();
        }
        for permit in self.permits.values() {
            permit.revoke_before_start();
        }
    }
}
/// Exclusive durable negotiation participant. The native application owns the account key.
///
/// The current account integration advertises native all-HD P2WSH only. The
/// bounded wire catalog also understands mixed keys and Taproot, but those
/// choices require separate complete-operation qualification before this owner
/// may advertise them.
pub struct Participant {
    pub(super) ledger: Ledger,
    pub(super) session: Session,
    pub(super) coordination: SecretKey,
    pub(super) publisher: SecretKey,
    pub(super) account: Option<AccountKey>,
    pub(super) expected_chain: Chain,
    pub(super) frost_host:
        Option<std::sync::Arc<dyn crate::wallet_signer::formation::FrostParticipant>>,
    /// The wallet holding a Post-quantum seat's recovery words.
    p2mr_custody: Option<std::sync::Arc<dyn crate::wallet_signer::p2mr::P2mrCustody>>,
    runtime: Runtime,
    transport: Option<Transport>,
    quiet_until: Option<u64>,
    foreground_authority: Option<crate::socket::hub::Authority>,
    pub(super) admitted: Option<Id>,
    /// FROST evidence from the retained originals, with the digest of the
    /// originals it was collected from.
    pub(super) frost_evidence:
        std::cell::RefCell<Option<(Id, std::sync::Arc<super::frost::Evidence>)>>,
}
impl core::fmt::Debug for Participant {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Participant(..)")
    }
}
fn random32(entropy: &mut impl Entropy) -> Result<Id, Error> {
    let mut bytes = [0; 32];
    entropy.fill(&mut bytes).ok_or(Error::Unsupported)?;
    Ok(bytes)
}
fn random_key(entropy: &mut impl Entropy) -> Result<SecretKey, Error> {
    for _ in 0..128 {
        if let Ok(key) = SecretKey::from_slice(&random32(entropy)?) {
            return Ok(key);
        }
    }
    Err(Error::Unsupported)
}
fn publisher(coordination: &SecretKey, setup: Id) -> Result<SecretKey, Error> {
    let prk = crate::crypto::hkdf::extract(
        b"Roundtable/Negotiation/Publisher",
        &coordination.secret_bytes(),
    );
    for counter in 0..=255u8 {
        let mut info = setup.to_vec();
        info.push(counter);
        let mut bytes = [0; 32];
        crate::crypto::hkdf::expand(&prk, &info, &mut bytes);
        if let Ok(key) = SecretKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
    Err(Error::Unsupported)
}
fn binding(account: &AccountKey) -> KeyBinding {
    let c = account.cosigner();
    KeyBinding::Hd {
        xpub: c.account_xpub(),
        fingerprint: c.master_fingerprint(),
        origin: c.account_derivation().clone(),
    }
}
fn network(chain: &Chain) -> Result<bitcoin::Network, Error> {
    Ok(match chain.network {
        0 => bitcoin::Network::Bitcoin,
        1 => bitcoin::Network::Testnet,
        2 => bitcoin::Network::Signet,
        3 => bitcoin::Network::Regtest,
        4 => bitcoin::Network::Testnet4,
        _ => return Err(Error::Malformed),
    })
}
/// Whether the Post-quantum type runs on this chain: Shrincsnet, or regtest for tests.
fn p2mr_chain(chain: &Chain) -> bool {
    matches!(
        crate::Network::from_negotiation_chain(chain),
        Some(crate::Network::Shrincsnet | crate::Network::Regtest)
    )
}
/// The Post-quantum type's fixed limits (`docs/p2mr-multisig-spec.md` §7): at most 30 inputs,
/// or 20 for 3-of-5, and 32 outputs. Spends are checked against them again at review.
fn p2mr_limits(intent: &IntentCore) -> Limits {
    Limits {
        inputs: roundtable_p2mr::weight::max_inputs(intent.threshold, intent.members) as u16,
        outputs: roundtable_p2mr::weight::MAX_OUTPUTS as u16,
        ..Limits::CEILINGS
    }
}
/// Why this seat cannot operate the exact selected candidate. A bounded local
/// fact derived from the candidate already in hand; it is never sent to a peer,
/// never journaled, and never a reason to refuse anything by itself. It exists
/// so a table that cannot form can say which shape refused it instead of only
/// that something did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Incompatibility {
    /// The selected policy is not the native all-HD P2WSH shape.
    PolicyChoice,
    /// The candidate's key for this seat is not this account's own binding.
    OwnKeyMismatch,
    /// The expected chain is not one this build can project a policy on.
    Chain,
    /// The key set and threshold do not form a policy this seat can operate.
    UnsupportedPolicy,
    /// The locally derived scripts differ from the candidate's own projection.
    ScriptMismatch,
}
/// Structural local checks of an exact candidate, independent of any device:
/// native all-HD P2WSH, this seat's own binding, HD keys only, and the
/// candidate's scripts matching the policy this seat would operate.
fn candidate_compatibility(
    selected: &Selected,
    own: &KeyBinding,
    seat: usize,
    chain: &Chain,
    root: Option<Id>,
) -> Admission {
    match candidate_incompatibility(
        &selected.configuration,
        &selected.policy,
        own,
        seat,
        chain,
        root,
    ) {
        None => Admission::Accepted,
        Some(_) => Admission::Incompatible,
    }
}
/// The same checks, in the same order, naming the first one that refuses.
/// `candidate_compatibility` is this function's verdict with the reason
/// dropped, so the two can never disagree about whether a candidate is
/// admissible.
fn candidate_incompatibility(
    configuration: &Configuration,
    projection: &ThresholdPolicy,
    own: &KeyBinding,
    seat: usize,
    chain: &Chain,
    root: Option<Id>,
) -> Option<Incompatibility> {
    let c = configuration;
    if c.choice.p2mr() {
        return p2mr_first_addresses(c, projection, own, seat, chain, root).err();
    }
    if c.choice != Choice::P2wshHd && !c.choice.musig2() {
        return Some(Incompatibility::PolicyChoice);
    }
    if c.members.get(seat).map(|(_, k)| k) != Some(own) {
        return Some(Incompatibility::OwnKeyMismatch);
    }
    let Ok(net) = network(chain) else {
        return Some(Incompatibility::Chain);
    };
    let policy = match OperatingPolicy::from_hd(c, net, u16::from(projection.threshold())) {
        Ok(policy) => policy,
        Err(reason) => return Some(reason),
    };
    for (branch, keychain) in [(0, Keychain::External), (1, Keychain::Internal)] {
        for index in [0, 1] {
            let Some(address) = policy.address(keychain, index) else {
                return Some(Incompatibility::ScriptMismatch);
            };
            if !projection
                .derive(branch, index)
                .is_ok_and(|p| p.script_pubkey == address.script_pubkey())
            {
                return Some(Incompatibility::ScriptMismatch);
            }
        }
    }
    None
}
/// A Post-quantum candidate's checks, in order: this seat's own stored binding, a chain the
/// type runs on, every seat's keys validated together (spec §1.4, by the table), and the first
/// receive address of every lane, computed by the table and again from the members' keys
/// (`docs/p2mr-multisig-spec.md` §4). Returns those addresses for the members to compare.
fn p2mr_first_addresses(
    configuration: &Configuration,
    projection: &ThresholdPolicy,
    own: &KeyBinding,
    seat: usize,
    chain: &Chain,
    root: Option<Id>,
) -> Result<Vec<bitcoin::Address>, Incompatibility> {
    if configuration.members.get(seat).map(|(_, k)| k) != Some(own) {
        return Err(Incompatibility::OwnKeyMismatch);
    }
    if !p2mr_chain(chain) {
        return Err(Incompatibility::Chain);
    }
    let net = network(chain).map_err(|_| Incompatibility::Chain)?;
    let root = root.ok_or(Incompatibility::UnsupportedPolicy)?;
    super::operating::p2mr_first_addresses(configuration, net, projection.threshold(), &root)
}
impl Participant {
    /// Adopt one immutable logical-owner capability for subsequent relay work.
    /// Durable Armed grants remain spent when the previous owner is revoked.
    pub fn set_transport_authority(&mut self, authority: crate::socket::hub::Authority) {
        self.foreground_authority = None;
        if self.runtime.set_authority(authority) {
            self.transport = None;
            self.quiet_until = None;
        }
    }
    /// The supplied capability must be revoked when either the native owner or
    /// the visible UI loses execution. The same capability fences actual I/O.
    pub(crate) fn set_foreground_transport_authority(
        &mut self,
        authority: crate::socket::hub::Authority,
    ) {
        self.set_transport_authority(authority.clone());
        self.foreground_authority = Some(authority);
    }
    /// Count a physical route once, and only when neither setup nor control
    /// can currently use it. A cold or deliberately detached owner has not
    /// observed a network failure.
    pub(crate) fn relay_health(&self) -> (usize, usize) {
        use crate::socket::courier::RelayConnectionState;
        let Some(transport) = &self.transport else {
            return (0, 0);
        };
        let setup: BTreeMap<_, _> = transport.lanes[0].unavailable_relays().collect();
        let mut down = 0;
        let mut refused = 0;
        for (route, control) in transport.lanes[1].unavailable_relays() {
            let Some(setup) = setup.get(&route) else {
                continue;
            };
            if *setup == RelayConnectionState::Refused && control == RelayConnectionState::Refused {
                refused += 1;
            } else {
                down += 1;
            }
        }
        (down, refused)
    }
    pub(crate) fn relay_diagnostics(&self) -> Vec<crate::table::member::RelayDiagnosticGroup> {
        use crate::table::member::{
            RelayDiagnosticGroup as Group, RelayDiagnosticPurpose as Purpose,
        };
        let cold;
        let transport = if let Some(t) = &self.transport {
            t
        } else {
            cold = Transport::new(&self.session, &self.ledger, 0);
            let Ok(t) = &cold else {
                return vec![];
            };
            t
        };
        vec![
            Group {
                purpose: Purpose::Formation,
                relays: transport.lanes[0].diagnostics(),
            },
            Group {
                purpose: Purpose::Cancellation,
                relays: transport.lanes[1].diagnostics(),
            },
        ]
    }
    /// Move refused-setup delivery to one named private store, without Bitcoin
    /// signing custody. The old owner is durably fenced before the new one opens.
    pub fn retire_refusal(&mut self, layout: &StoreLayout, now: u64) -> Result<Self, Error> {
        if self.session.intent()?.intent()?.choice.frost()
        {
            // Replay journal-protected public recovery originals before a SQL
            // snapshot is exported to an owner without host-key custody.
            frost::advance(self, now)?;
            if frost::retirement_blocked(self)?
                || (frost::round2_retained(self)? && self.frost_certified_recovery()?.is_none())
            {
                return Err(Error::Dependency);
            }
        }
        use bitcoin::hashes::{sha256, Hash};
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?;
        let target =
            sha256::Hash::hash(layout.database.as_os_str().as_encoded_bytes()).to_byte_array();
        // Revocation linearizes before the source enters its durable transfer.
        self.transport = None;
        let capsule = self.session.export_refusal(
            &mut self.ledger,
            target,
            ledger.history_identity(),
            self.coordination,
            now,
        )?;
        let session = Session::import_refusal(&mut ledger, &capsule, target)?;
        self.session
            .confirm_refusal_import(&mut self.ledger, &ledger, &capsule)?;
        let key = session.refusal_coordination()?;
        let chain = session.intent()?.intent()?.chain.clone();
        Self::assemble(ledger, session, key, None, chain, now)
    }
    /// Reopen an already transferred refusal owner; no account key is required.
    pub fn reopen_refusal(layout: &StoreLayout, now: u64) -> Result<Self, Error> {
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?;
        let session = Session::reopen(&mut ledger)?.ok_or(Error::Storage)?;
        let key = session.refusal_coordination()?;
        let chain = session.intent()?.intent()?.chain.clone();
        Self::assemble(ledger, session, key, None, chain, now)
    }
    /// Durable refusal/receipt owner without creating an account or enrolling.
    /// The derived coordination key is never advertised by this owner.
    pub fn refusal_owner(
        layout: &StoreLayout,
        invitation: PrivateInvitation,
        now: u64,
    ) -> Result<Self, Error> {
        let coordination = publisher(
            &invitation.invitation_secret,
            invitation.intent.intent()?.id(),
        )?;
        let chain = invitation.intent.intent()?.chain.clone();
        Self::join(layout, invitation, coordination, None, chain, now)
    }
    /// Save memberless refusal-delivery authority before discarding an app capsule.
    pub fn retain_refusal_owner(&mut self) -> Result<(), Error> {
        if self.account.is_some() {
            return Err(Error::Decision);
        }
        self.session
            .retain_refusal_owner(&mut self.ledger, &self.coordination)
    }
    /// Transfer already authenticated refusal evidence into durable control delivery.
    pub fn retain_refusal(&mut self, evidence: &RefusalEvidence, now: u64) -> Result<(), Error> {
        if evidence.setup() != self.session.intent()?.intent()?.id() {
            return Err(Error::Unauthorized);
        }
        for wire in evidence.originals() {
            self.session.receive(&mut self.ledger, wire, now)?;
        }
        Ok(())
    }
    /// Public original refusal proofs, suitable for local recovery or UI diagnostics.
    pub fn refusals(&self) -> Result<Vec<RefusalEvidence>, Error> {
        let originals = self.original_messages()?;
        let intent = self.session.intent()?;
        originals.iter().filter_map(|wire|match wire {
            Wire::Reject{authority,..}=>Some(RefusalEvidence::new(intent.clone(),
                originals.iter().find(|w|matches!(w,Wire::Claim{core,..} if Some(core.id())==authority.claim)).cloned(),wire.clone())),
            _=>None,
        }).collect()
    }
    pub(crate) fn setup_stream(&self) -> Result<crate::crypto::stream::StreamKey, Error> {
        Ok(self.session.channels()?.into_setup_stream())
    }
    pub(crate) fn is_restored(&self) -> bool {
        self.session.is_restored()
    }
    /// Whether setup has ended at this seat, which is to say the table formed.
    pub(crate) fn sealed(&self) -> bool {
        self.session.sealed().is_some()
    }
    /// The configuration setup ended on at this seat, once it has.
    pub(crate) fn sealed_configuration(&self) -> Option<Id> {
        self.session.sealed()
    }
    pub(crate) fn table_stream(&self) -> Result<crate::crypto::stream::StreamKey, Error> {
        let root = self.session.root().ok_or(Error::Dependency)?;
        let wallet = self.session.intent()?.intent()?.wallet;
        crate::crypto::stream::StreamKey::derive(
            crate::crypto::stream::Plane::Table,
            &root,
            &wallet,
        )
        .map_err(|_| Error::Unsupported)
    }
    pub(crate) fn owner_parts(&self) -> Result<(Wire, SecretKey, SecretKey, AccountKey), Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        Ok((
            self.session.intent()?,
            self.coordination,
            self.publisher,
            self.account.as_ref().ok_or(Error::Dependency)?.duplicate(),
        ))
    }
    pub(crate) fn original_messages(&self) -> Result<Vec<Wire>, Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        self.session.originals()
    }
    pub(crate) fn table_root(&self) -> Option<Id> {
        self.session.root()
    }
    pub(crate) fn check_store(&self) -> Result<(), Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)
    }
    pub(crate) fn refresh_time(&mut self, now: u64) -> Result<(), Error> {
        self.session.observe_time(&mut self.ledger, now)
    }
    /// Commit a fresh setup before any invitations or signed originals leave this owner.
    pub fn found(
        layout: &StoreLayout,
        setup: Setup,
        coordination: SecretKey,
        account: AccountKey,
        now: u64,
    ) -> Result<Self, Error> {
        let mut entropy = OsEntropy;
        let mut ledger = Ledger::open(layout, &mut entropy).map_err(|_| Error::Storage)?;
        if let Some(session) = Session::reopen(&mut ledger)? {
            let intent = session.intent()?;
            let core = intent.intent()?;
            if session.seat() != 0
                || core.wallet != setup.wallet
                || core.chain != setup.chain
                || core.name != setup.name
                || core.members != setup.members
                || core.threshold != setup.threshold
                || core.formation_routes != setup.formation_routes
                || core.wallet_routes != setup.wallet_routes
                || core.founder != public_key(&coordination)
                || (!session.is_restored()
                    && (core.choice != setup.choice
                        || core.minimums != setup.minimums
                        || core.required_recipients != setup.required_recipients))
            {
                return Err(Error::Unauthorized);
            }
            return Self::assemble(
                ledger,
                session,
                coordination,
                Some(account),
                setup.chain,
                now,
            );
        }
        // The Post-quantum type runs only on the chains whose rules it implements.
        if setup.choice.p2mr() && !p2mr_chain(&setup.chain) {
            return Err(Error::Unsupported);
        }
        let formation_secret = random32(&mut entropy)?;
        let root = random32(&mut entropy)?;
        let invitations = (1..setup.members)
            .map(|_| random_key(&mut entropy))
            .collect::<Result<Vec<_>, _>>()?;
        let expected_chain = setup.chain.clone();
        let intent = sign_intent(
            IntentCore {
                nonce: formation_commitment(&formation_secret),
                wallet: setup.wallet,
                chain: setup.chain,
                name: setup.name,
                formation_routes: setup.formation_routes,
                wallet_routes: setup.wallet_routes,
                root_commitment: root_commitment(&root),
                threshold: setup.threshold,
                members: setup.members,
                founder: public_key(&coordination),
                invitations: invitations.iter().map(public_key).collect(),
                choice: setup.choice,
                behaviors: vec![0],
                minimums: setup.minimums,
                required_recipients: setup.required_recipients,
                table_created: now,
            },
            &coordination,
        )?;
        let session = Session::start(
            &mut ledger,
            intent,
            0,
            formation_secret,
            None,
            invitations,
            Some(root),
            now,
        )?;
        Self::assemble(
            ledger,
            session,
            coordination,
            Some(account),
            expected_chain,
            now,
        )
    }
    /// Accept an authenticated private invitation; temporary absent custody leaves enrollment pending.
    pub fn join(
        layout: &StoreLayout,
        invitation: PrivateInvitation,
        coordination: SecretKey,
        account: Option<AccountKey>,
        expected_chain: Chain,
        now: u64,
    ) -> Result<Self, Error> {
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?;
        if let Some(session) = Session::reopen(&mut ledger)? {
            if session.seat() != invitation.seat
                || session.intent()?.intent()?.id() != invitation.intent.intent()?.id()
            {
                return Err(Error::Unauthorized);
            }
            return Self::assemble(ledger, session, coordination, account, expected_chain, now);
        }
        let session = Session::start(
            &mut ledger,
            invitation.intent,
            invitation.seat,
            invitation.formation_secret,
            Some(invitation.invitation_secret),
            vec![],
            None,
            now,
        )?;
        Self::assemble(ledger, session, coordination, account, expected_chain, now)
    }
    /// Resume the protected decision and original messages; reopening grants no new service lease.
    pub fn reopen(
        layout: &StoreLayout,
        coordination: SecretKey,
        account: Option<AccountKey>,
        expected_chain: Chain,
        now: u64,
    ) -> Result<Self, Error> {
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?;
        let session = Session::reopen(&mut ledger)?.ok_or(Error::Storage)?;
        Self::assemble(ledger, session, coordination, account, expected_chain, now)
    }
    /// Validate recovery custody and its complete archive without opening a store.
    pub fn validate_restore(
        archive: &Wire,
        seat: u8,
        coordination: &SecretKey,
        account: &AccountKey,
        expected_chain: &Chain,
    ) -> Result<(), Error> {
        archive.verify(archive, &[])?;
        let Wire::Agreement {
            intent,
            configuration,
            candidate,
            approvals,
            ..
        } = archive
        else {
            return Err(Error::Malformed);
        };
        let core = intent.intent()?;
        let (claim, key) = configuration
            .members
            .get(usize::from(seat))
            .ok_or(Error::Unauthorized)?;
        if &core.chain != expected_chain
            || claim.coordination != public_key(coordination)
            || claim.publisher != public_key(&publisher(coordination, core.id())?)
            // A Post-quantum seat's binding holds SHRINCS keys, not this account's: the
            // coordination key above authenticates the seat, and its keys come from the same
            // recovery words through its P2MR custody once that is attached.
            || (!matches!(key, KeyBinding::P2mr { .. }) && *key != binding(account))
            || !matches!(approvals.get(usize::from(seat)), Some(Wire::Approval { seat: own, configuration: id, .. }) if *own == seat && *id == configuration.id())
        {
            return Err(Error::Unauthorized);
        }
        carrier::open_root(intent, candidate, seat, coordination)?;
        Ok(())
    }
    /// Reopen a formed table from a validated archive and the original seat keys.
    pub fn restore(
        layout: &StoreLayout,
        archive: Wire,
        seat: u8,
        coordination: SecretKey,
        account: AccountKey,
        expected_chain: Chain,
        now: u64,
    ) -> Result<Self, Error> {
        Self::validate_restore(&archive, seat, &coordination, &account, &expected_chain)?;
        let setup = match &archive {
            Wire::Agreement { intent, .. } => intent.intent()?.id(),
            _ => return Err(Error::Malformed),
        };
        let mut ledger = Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?;
        if let Some(session) = Session::reopen(&mut ledger)? {
            if session.seat() != seat || session.intent()?.intent()?.id() != setup {
                return Err(Error::Unauthorized);
            }
            return Self::assemble(
                ledger,
                session,
                coordination,
                Some(account),
                expected_chain,
                now,
            );
        }
        let session = Session::restore(&mut ledger, archive, seat, &coordination, now)?;
        Self::assemble(
            ledger,
            session,
            coordination,
            Some(account),
            expected_chain,
            now,
        )
    }
    pub(super) fn assemble(
        ledger: Ledger,
        session: Session,
        coordination: SecretKey,
        account: Option<AccountKey>,
        expected_chain: Chain,
        now: u64,
    ) -> Result<Self, Error> {
        let intent = session.intent()?;
        let publisher = publisher(&coordination, intent.intent()?.id())?;
        // Recovering under changed messaging custody never changes a seat binding.
        for w in session.originals()? {
            if let Wire::Claim { core, .. } = w {
                if (account.is_some() || session.approved())
                    && core.seat == session.seat()
                    && (core.coordination != public_key(&coordination)
                        || core.publisher != public_key(&publisher))
                {
                    return Err(Error::Unauthorized);
                }
            }
        }
        let admitted = if session.is_restored() {
            session.admission()
        } else {
            None
        };
        let mut result = Self {
            ledger,
            session,
            coordination,
            publisher,
            account,
            expected_chain,
            frost_host: None,
            p2mr_custody: None,
            runtime: Runtime::production(),
            transport: None,
            quiet_until: None,
            foreground_authority: None,
            admitted,
            frost_evidence: std::cell::RefCell::new(None),
        };
        result.session.observe_time(&mut result.ledger, now)?;
        let core = intent.intent()?;
        let unsupported_routes = crate::table::relays::RelaySets::new(
            core.formation_routes.clone(),
            core.wallet_routes.clone(),
        )
        .is_err();
        if core.chain != result.expected_chain
            || unsupported_routes
            || (core.choice.p2mr() && !p2mr_chain(&core.chain))
        {
            if !result.session.decided() {
                result.session.reject(
                    &mut result.ledger,
                    Some(&result.coordination),
                    RejectReason::UnsupportedIntent,
                    now,
                )?;
            }
            return Ok(result);
        }
        if result.session.is_restored() {
            return Ok(result);
        }
        result.enroll(now)?;
        result.advance(now)?;
        Ok(result)
    }
    fn enroll(&mut self, now: u64) -> Result<(), Error> {
        if self.session.intent()?.intent()?.choice.frost()
        {
            return Ok(());
        }
        if self.session.decided() || !matches!(self.session.outcome()?, Outcome::Pending) {
            return Ok(());
        }
        let intent = self.session.intent()?;
        let core = intent.intent()?;
        let (key, limits, recipients) = if core.choice.p2mr() {
            let Some(key) = self.p2mr_binding(now)? else {
                return Ok(());
            };
            (key, p2mr_limits(core), vec![0, 1, 2, 3, 4, 5])
        } else {
            let Some(account) = &self.account else {
                return Ok(());
            };
            (binding(account), Limits::CEILINGS, vec![0, 1, 2, 3, 4])
        };
        self.session.enroll(
            &mut self.ledger,
            &self.coordination,
            &self.publisher,
            OfferCore {
                setup: core.id(),
                seat: self.session.seat(),
                claim: [0; 32],
                behaviors: core.behaviors.clone(),
                minimums: Minimums::default(),
                required_recipients: vec![],
                option: Some(PolicyOption {
                    choice: core.choice,
                    key,
                    peer_origins: PeerOrigins::Any,
                    limits,
                    recipients,
                }),
            },
            now,
        )
    }
    fn advance(&mut self, now: u64) -> Result<(), Error> {
        if self
            .session
            .sealed()
            .is_some_and(|id| self.admitted == Some(id))
            && !self.session.is_restored()
        {
            // This owner has already checked the immutable formed candidate.
            // Transport still serves other seats and observes lease expiry.
            self.check_store()?;
            return self.refresh_time(now);
        }
        if self.session.intent()?.intent()?.choice.frost()
        {
            return frost::advance(self, now);
        }
        if !matches!(
            self.session.outcome()?,
            Outcome::Pending | Outcome::Formed(_)
        ) {
            return Ok(());
        }
        if !self.session.decided() {
            if let Selection::Incompatible(reason) = self.session.selection()? {
                self.session
                    .reject(&mut self.ledger, Some(&self.coordination), reason, now)?;
                return Ok(());
            }
            if self.session.seat() == 0 {
                self.session.propose(
                    &mut self.ledger,
                    &self.coordination,
                    &mut self.runtime,
                    now,
                )?;
            }
        }
        if self.own_binding()?.is_none() {
            return Ok(());
        }
        if matches!(
            self.session.candidate_selected(),
            Err(Error::Unauthorized | Error::Unsupported)
        ) {
            if !self.session.decided() {
                self.session.reject(
                    &mut self.ledger,
                    Some(&self.coordination),
                    RejectReason::InvalidCandidate,
                    now,
                )?;
            }
            self.admitted = None;
            return Ok(());
        }
        self.admit_candidate(now)
    }

    fn admit_candidate(&mut self, now: u64) -> Result<(), Error> {
        let own = self.own_binding()?.ok_or(Error::Dependency)?;
        let seat = self.session.seat() as usize;
        let chain = self.expected_chain.clone();
        let admitted = self.p2mr_root().and_then(|root| {
            self.session.admit(
                &mut self.ledger,
                &self.coordination,
                |selected| candidate_compatibility(selected, &own, seat, &chain, root),
                now,
            )
        });
        match admitted {
            Ok(Admission::Accepted) => {
                self.admitted = self.session.candidate()?.and_then(|w| match w {
                    Wire::Candidate { configuration, .. } => Some(configuration.id()),
                    _ => None,
                })
            }
            Ok(Admission::Incompatible | Admission::UserRefused)
            | Err(Error::Unauthorized | Error::Unsupported) => {
                self.admitted = None;
                if !self.session.decided() {
                    self.session.reject(
                        &mut self.ledger,
                        Some(&self.coordination),
                        RejectReason::CandidateAdmissionFailed,
                        now,
                    )?;
                }
            }
            Ok(Admission::Pending) | Err(Error::Dependency | Error::Decision) => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }
    /// Attach the wallet holding this Post-quantum seat's recovery words, then derive the
    /// seat's keys and resume durable formation. Fails without building an Offer if the
    /// wallet's keys are not valid in their roles.
    pub fn enable_p2mr(
        &mut self,
        custody: impl crate::wallet_signer::p2mr::P2mrCustody + 'static,
        now: u64,
    ) -> Result<(), Error> {
        if !self.session.intent()?.intent()?.choice.p2mr() {
            return Err(Error::Unsupported);
        }
        self.p2mr_custody = Some(std::sync::Arc::new(custody));
        self.enroll(now)?;
        self.advance(now)
    }
    /// Whether this is a Post-quantum seat whose keys are not stored yet: its custody is still
    /// generating them (or none is attached). False for every other kind.
    pub(crate) fn p2mr_keys_pending(&self) -> bool {
        let p2mr = self
            .session
            .intent()
            .ok()
            .and_then(|intent| intent.intent().ok().map(|intent| intent.choice.p2mr()))
            .unwrap_or(false);
        p2mr && !matches!(self.session.p2mr_binding(), Ok(Some(_)))
    }
    /// The key this seat brings to the candidate: its stored P2MR binding, or its HD account.
    fn own_binding(&self) -> Result<Option<KeyBinding>, Error> {
        if self.session.intent()?.intent()?.choice.p2mr() {
            return self.session.p2mr_binding();
        }
        Ok(self.account.as_ref().map(binding))
    }
    /// This Post-quantum seat's binding: the stored one, or else one derived by its custody
    /// for a device id that is drawn and stored first (`docs/p2mr-multisig-spec.md` §4).
    /// `None` while no custody is attached.
    fn p2mr_binding(&mut self, now: u64) -> Result<Option<KeyBinding>, Error> {
        if let Some(binding) = self.session.p2mr_binding()? {
            return Ok(Some(binding));
        }
        let Some(custody) = self.p2mr_custody.clone() else {
            return Ok(None);
        };
        let device = self
            .session
            .p2mr_device(&mut self.ledger, &mut OsEntropy, now)?;
        let setup = self.session.intent()?.intent()?.id();
        let keys = custody.keys(setup, device).map_err(|_| Error::Dependency)?;
        let binding = KeyBinding::P2mr {
            rules_version: roundtable_core::negotiation::P2MR_RULES_VERSION,
            device,
            static_key: keys.static_key,
            identity_key: keys.identity_key,
        };
        // Each key in its role, and the two distinct, before anything leaves this seat.
        if KeyBinding::parse(&binding.value()).as_ref() != Ok(&binding)
            || keys.static_key == keys.identity_key
        {
            return Err(Error::Malformed);
        }
        self.session
            .store_p2mr_keys(&mut self.ledger, &binding, keys.cache, now)?;
        Ok(Some(binding))
    }
    /// This Post-quantum seat's signing material: the custody holding its recovery words, the
    /// setup id, its own stored binding (with the device id this seat drew) and the static
    /// key's tree cache. `None` until custody is attached and the keys are stored.
    pub(crate) fn p2mr_signing(
        &self,
    ) -> Result<
        Option<(
            std::sync::Arc<dyn crate::wallet_signer::p2mr::P2mrCustody>,
            Id,
            KeyBinding,
            Vec<u8>,
        )>,
        Error,
    > {
        let (Some(custody), Some(binding), Some(cache)) = (
            self.p2mr_custody.clone(),
            self.session.p2mr_binding()?,
            self.session.p2mr_cache(),
        ) else {
            return Ok(None);
        };
        let setup = self.session.intent()?.intent()?.id();
        Ok(Some((custody, setup, binding, cache.to_vec())))
    }
    /// This Post-quantum seat's custody and setup id, once custody is attached. A restored
    /// seat has no stored binding or tree cache ([`Self::p2mr_signing`] is `None`): it signs
    /// its old keys statelessly through the custody alone, and draws a new device id.
    pub(crate) fn p2mr_custody(
        &self,
    ) -> Result<Option<(std::sync::Arc<dyn crate::wallet_signer::p2mr::P2mrCustody>, Id)>, Error>
    {
        let Some(custody) = self.p2mr_custody.clone() else {
            return Ok(None);
        };
        Ok(Some((custody, self.session.intent()?.intent()?.id())))
    }
    /// The table root a Post-quantum candidate's addresses derive from: the one this seat
    /// holds, or else the one its box in the candidate opens to. `None` for other profiles
    /// and before a candidate.
    fn p2mr_root(&self) -> Result<Option<Id>, Error> {
        let intent = self.session.intent()?;
        if !intent.intent()?.choice.p2mr() {
            return Ok(None);
        }
        if let Some(root) = self.session.root() {
            return Ok(Some(root));
        }
        let Some(candidate) = self.session.candidate()? else {
            return Ok(None);
        };
        carrier::open_root(&intent, &candidate, self.session.seat(), &self.coordination).map(Some)
    }
    /// Export one seat's confidential invitation after durable setup creation.
    pub fn invitation(&self, seat: u8) -> Result<PrivateInvitation, Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        self.session.invitation(seat)
    }
    /// Scheduling advice only. Delivery and approval check their own authority.
    pub(crate) fn delivery_schedule(&self, now: u64) -> Result<(bool, Option<u64>), Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        Ok((self.session.service_active(now), self.transport_wake(now)))
    }
    pub(crate) fn invitation_status(&self, now: u64) -> Result<InvitationStatus, Error> {
        let (service_active, next_wake) = self.delivery_schedule(now)?;
        Ok(InvitationStatus {
            seat: self.session.seat(),
            decided: self.session.decided(),
            approved: self.session.approved(),
            service_active,
            service_deadline: self.session.service_deadline(),
            next_wake,
        })
    }
    pub(super) fn transport_wake(&self, now: u64) -> Option<u64> {
        if !self
            .session
            .delivery_allowed(now, self.foreground_authority.as_ref())
        {
            return None;
        }
        let network = self.quiet_until.or_else(|| {
            self.transport.as_ref().and_then(|transport| {
                transport
                    .lanes
                    .iter()
                    .filter_map(|lane| lane.work(now).next_wakeup_unix)
                    .min()
            })
        });
        self.session
            .next_wake_for(now, self.foreground_authority.as_ref())
            .into_iter()
            .chain(network)
            .min()
    }
    #[cfg(test)]
    pub(crate) fn test_review_calls() -> usize {
        REVIEW_CALLS.with(std::cell::Cell::get)
    }

    /// Review immutable public facts without producing consent or a funding address.
    pub fn review(&self, now: u64) -> Result<Review, Error> {
        self.formation_review(now, false)
    }

    pub(crate) fn operating_review(&self, now: u64) -> Result<Review, Error> {
        self.formation_review(now, true)
    }

    fn formation_review(&self, now: u64, _operating: bool) -> Result<Review, Error> {
        self.check_store()?;
        #[cfg(test)]
        REVIEW_CALLS.with(|calls| calls.set(calls.get() + 1));
        if self.session.intent()?.intent()?.choice.frost()
        {
            return frost::review(self, now, _operating);
        }
        let selected = match self.session.selection() {
            Ok(Selection::Selected(s))
                if self.session.candidate()?.is_some_and(|w| {
                    matches!(w, Wire::Candidate { configuration, offers, .. }
                        if configuration == s.configuration && offers == s.offers)
                }) =>
            {
                Some(s)
            }
            _ => None,
        };
        let retained = match self.session.candidate()? {
            Some(Wire::Candidate { configuration, .. })
                if selected.is_none() && self.session.is_restored() =>
            {
                Some(configuration)
            }
            _ => None,
        };
        let admitted = selected
            .as_ref()
            .is_some_and(|s| self.admitted == Some(s.configuration.id()))
            || retained
                .as_ref()
                .is_some_and(|c| self.admitted == Some(c.id()));
        // Derived only while it can still matter. An admitted candidate has
        // already passed every one of these checks, so paying for them on each
        // status read would buy nothing.
        // Selection stops answering once this seat's decision is durable, so a
        // refused seat reads the retained authenticated candidate instead and
        // reprojects its policy the way selection did. That is what makes the
        // reason survive the refusal and a restart. `candidate` below keeps its
        // own narrower meaning — a candidate still open for decision — and an
        // approved or formed seat pays for none of this.
        let reviewed = match (&selected, self.session.candidate()?) {
            (Some(s), _) => Some((s.configuration.clone(), s.policy.clone())),
            (None, Some(Wire::Candidate { configuration, .. }))
                if self.session.decided() && !self.session.approved() =>
            {
                let keys = configuration
                    .members
                    .iter()
                    .map(|(_, k)| k.clone())
                    .collect::<Vec<_>>();
                project_policy(
                    self.session.intent()?.intent()?,
                    configuration.choice,
                    &keys,
                )
                .ok()
                .map(|policy| (configuration, policy))
            }
            _ => None,
        };
        let own = self.own_binding()?;
        let root = match &reviewed {
            Some(_) => self.p2mr_root().ok().flatten(),
            None => None,
        };
        let incompatibility = match (&reviewed, &own) {
            (Some((configuration, policy)), Some(own))
                if self.admitted != Some(configuration.id()) =>
            {
                candidate_incompatibility(
                    configuration,
                    policy,
                    own,
                    self.session.seat() as usize,
                    &self.expected_chain,
                    root,
                )
            }
            _ => None,
        };
        let first_addresses = match (&reviewed, &own) {
            (Some((configuration, policy)), Some(own)) if configuration.choice.p2mr() => {
                p2mr_first_addresses(
                    configuration,
                    policy,
                    own,
                    self.session.seat() as usize,
                    &self.expected_chain,
                    root,
                )
                .map(|addresses| addresses.iter().map(ToString::to_string).collect())
                .unwrap_or_default()
            }
            _ => Vec::new(),
        };
        let candidate = selected.map(|s| s.configuration).or(retained);
        let originals = self.session.observe_originals()?;
        let (agreement_received, local_agreement_receipt) = originals.agreement_receipts()?;
        Ok(Review {
            agreement_received,
            local_agreement_receipt,
            setup: self.session.intent()?.intent()?.id(),
            seat: self.session.seat(),
            outcome: originals.outcome()?,
            admitted,
            incompatibility,
            candidate,
            decided: self.session.decided(),
            approved: self.session.approved(),
            service_active: self.session.service_active(now),
            service_deadline: self.session.service_deadline(),
            next_wake: self.transport_wake(now),
            frost: None,
            first_addresses,
        })
    }
    /// Explicitly approve the exact configuration currently displayed to the user.
    pub fn approve(&mut self, configuration: Id, now: u64) -> Result<(), Error> {
        self.advance(now)?;
        if self.admitted != Some(configuration) {
            return Err(Error::Decision);
        }
        if self.session.intent()?.intent()?.choice.frost()
        {
            return frost::approve(self, configuration, now);
        }
        self.session
            .approve(&mut self.ledger, &self.coordination, now)?;
        Ok(())
    }
    /// Explicitly refuse this attempt, including before account enrollment.
    pub fn reject(&mut self, now: u64) -> Result<(), Error> {
        self.session.reject(
            &mut self.ledger,
            Some(&self.coordination),
            RejectReason::UserRefused,
            now,
        )?;
        Ok(())
    }
    /// Resume delivery of original evidence without changing the exclusive decision.
    pub fn retry_delivery(&mut self, now: u64) -> Result<(), Error> {
        self.session.retry_delivery(&mut self.ledger, now)?;
        self.transport = None;
        self.quiet_until = None;
        Ok(())
    }
    /// Process bounded relay work, then reevaluate selection and exact software admission.
    /// Returns the number of newly retained original messages.
    pub fn poll(&mut self, now: u64) -> Result<usize, Error> {
        self.poll_inner(now, None)
    }
    /// Keep one original host deadline across both formation lanes. Completed
    /// receive/publication accounting remains durable after that bound; no
    /// later lane or protocol advance starts once it expires.
    pub fn poll_until(&mut self, now: u64, deadline: NativeDeadline) -> Result<usize, Error> {
        self.poll_inner(now, Some(deadline))
    }
    fn poll_inner(&mut self, now: u64, deadline: Option<NativeDeadline>) -> Result<usize, Error> {
        if deadline.is_some_and(|end| end.remaining().is_err()) {
            return Ok(0);
        }
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        // Housekeeping at the start of a turn, outside every protected ordering.
        // This store is written for as long as the seat delivers, and nothing
        // else folds its write-ahead file back into the database.
        self.ledger.maintain_wal().map_err(|_| Error::Storage)?;
        self.session.observe_time(&mut self.ledger, now)?;
        // A Post-quantum seat whose custody was still generating its keys when it was
        // attached (a static key takes seconds) enrolls in the first turn after they are ready.
        if self.p2mr_custody.is_some() && self.session.p2mr_binding()?.is_none() {
            match self.enroll(now) {
                // Keys not ready yet, or this seat may no longer enroll.
                Ok(()) | Err(Error::Dependency | Error::Decision) => {}
                Err(error) => return Err(error),
            }
        }
        let foreground = self.foreground_authority.clone();
        if !self.session.delivery_allowed(now, foreground.as_ref()) {
            self.transport = None;
            return Ok(0);
        }
        if self.quiet_until.is_some_and(|until| now < until)
            && self
                .session
                .quiet_formation(&self.ledger, now, foreground.as_ref())?
        {
            return Ok(0);
        }
        self.quiet_until = None;
        let mut transport = match self.transport.take() {
            Some(t) => t,
            None => Transport::new(&self.session, &self.ledger, now)?,
        };
        let result = (|| {
            let mut arrivals = 0;
            transport.observe(&mut self.session, &mut self.ledger)?;
            for carrier in self.session.pending_carriers(&self.ledger)? {
                if carrier.expires <= now
                    || carrier
                        .grants
                        .iter()
                        .all(|grant| grant.state == GrantState::Observed)
                {
                    transport.revoke_carrier(carrier.id);
                }
            }
            self.session.retire_carriers(&mut self.ledger, now, None)?;
            let pending = self.session.pending_carriers(&self.ledger)?;
            if self.session.urgent_refusal() {
                if let Some(receipt) = pending.iter().find(|carrier| {
                    carrier.lane == 1
                        && Wire::decode(&carrier.wire).is_ok_and(|wire| wire.kind() == 6)
                }) {
                    transport.revoke_carrier(receipt.id);
                    self.session
                        .retire_carriers(&mut self.ledger, now, Some(receipt.id))?;
                }
            }
            let member = SealKey::from_secret(self.coordination);
            for _ in 0..2 {
                if deadline.is_some_and(|end| end.remaining().is_err()) {
                    break;
                }
                if !self.session.reserve_carrier(
                    &mut self.ledger,
                    Some(&self.coordination),
                    now,
                    foreground.as_ref(),
                    |wire| {
                        transport
                            .channels
                            .wrap(wire, &member, now, &mut self.runtime)
                    },
                )? {
                    break;
                }
            }
            transport.sync_pending(&self.session.pending_carriers(&self.ledger)?);
            transport.arm_ready(
                &mut self.session,
                &mut self.ledger,
                now,
                foreground.as_ref(),
                deadline,
            )?;
            // Each lane gets at most its normal slice, inside the original
            // combined deadline. A completed page is still accounted below.
            for lane in [1, 0] {
                let slice = NativeDeadline::after(Duration::from_millis(500))
                    .unwrap_or_else(|_| NativeDeadline::expired());
                let until = deadline.map_or(slice, |end| end.intersect(slice));
                if until.remaining().is_err() {
                    break;
                }
                let progress = self.runtime.pump_with_recovery_until(
                    &mut transport.lanes[lane],
                    transport.channels.stream(lane == 1),
                    16,
                    crate::socket::seams::Deadline::from_bound(until),
                    &mut transport.recovery,
                );
                let admitted_count = progress.admitted.len();
                let events = progress
                    .admitted
                    .into_iter()
                    .map(|event| {
                        (
                            event.id,
                            transport.channels.open(lane == 1, &event.content).ok(),
                        )
                    })
                    .collect();
                let (accepted, checkpoints, handled) = self.session.receive_page(
                    &mut self.ledger,
                    lane as u8,
                    events,
                    &progress.recovery_pages,
                    now,
                )?;
                arrivals += accepted;
                for credit in &progress.transport_credits {
                    if handled.len() < admitted_count {
                        credit.retire_incomplete();
                    } else {
                        credit.committed();
                    }
                }
                transport.lanes[lane].recovery_committed(&checkpoints, &handled);
                if let Some(cursor) = progress.proposed_cursor {
                    transport.lanes[lane].cursor_committed(cursor);
                }
            }
            transport.observe(&mut self.session, &mut self.ledger)?;
            for carrier in self.session.pending_carriers(&self.ledger)? {
                if carrier.expires <= now
                    || carrier
                        .grants
                        .iter()
                        .all(|grant| grant.state == GrantState::Observed)
                {
                    transport.revoke_carrier(carrier.id);
                }
            }
            self.session.retire_carriers(&mut self.ledger, now, None)?;
            transport.sync_pending(&self.session.pending_carriers(&self.ledger)?);
            if deadline.is_none_or(|end| end.remaining().is_ok()) {
                self.advance(now)?;
            }
            Ok(arrivals)
        })();
        if result.is_ok() {
            let caught_up = transport
                .lanes
                .iter()
                .all(|lane| lane.history_observed_since(transport.opened_at));
            if caught_up
                && self
                    .session
                    .quiet_formation(&self.ledger, now, foreground.as_ref())?
            {
                self.quiet_until = Some(now.saturating_add(300));
                // Dropping this logical transport revokes its grants and scopes.
            } else {
                self.transport = Some(transport);
            }
        }
        result
    }
    /// Save the complete public agreement for recovery after unanimous approval.
    /// Applications still need their descriptor-alias registry before installing a wallet.
    pub fn save_recovery(&mut self, now: u64) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        self.session.commit_recovery(&mut self.ledger, now)
    }
    /// Read only verified public formation evidence. No snapshot, secret root,
    /// signing key, mutation, network effect, or recovery handoff is returned.
    pub fn public_agreement(&self) -> Result<Option<Vec<u8>>, Error> {
        self.session.public_agreement()
    }
    /// Bind activation to the operating ledger's protected installation identity.
    /// A reused wallet ID cannot authorize a new independent signing history.
    pub(crate) fn activate_for_history(
        &mut self,
        registry: &mut WalletRegistry,
        history: Id,
        now: u64,
    ) -> Result<Activation, Error> {
        let archive = Wire::decode(&self.save_recovery(now)?)?;
        let configuration = archive.archive_configuration()?;
        let intent = archive.archive_intent()?;
        let policy = self.admitted_policy(&archive)?.ok_or(Error::Decision)?;
        let owner = registry.claim_agreement(&archive, history)?;
        if owner != (intent.wallet, history) && !(self.is_restored() && owner.0 == intent.wallet) {
            return Ok(Activation::ExistingWallet(owner.0));
        }
        Ok(Activation::Wallet {
            policy,
            configuration: configuration.clone(),
        })
    }

    fn admitted_policy(&self, archive: &Wire) -> Result<Option<OperatingPolicy>, Error> {
        self.ledger.ensure_usable().map_err(|_| Error::Storage)?;
        let configuration = archive.archive_configuration()?;
        let intent = archive.archive_intent()?;
        if self.admitted != Some(configuration.id())
            || !self.session.permits_activation(&archive)?
            || self.session.intent()?.intent()? != intent
        {
            return Ok(None);
        }
        self.operating_policy(intent, configuration).map(Some)
    }

    fn operating_policy(
        &self,
        intent: &IntentCore,
        configuration: &Configuration,
    ) -> Result<OperatingPolicy, Error> {
        if configuration.choice.frost() {
            return frost::project(intent, configuration).map(|p| {
                OperatingPolicy::KeyPath(crate::motion::key_path::KeyPathPolicy::Frost(p))
            });
        }
        if configuration.choice.p2mr() {
            let root = self.session.root().ok_or(Error::Dependency)?;
            return OperatingPolicy::from_p2mr(
                configuration,
                network(&self.expected_chain)?,
                intent.threshold,
                &root,
            )
            .map_err(|_| Error::Unsupported);
        }
        OperatingPolicy::from_hd(
            configuration,
            network(&self.expected_chain)?,
            u16::from(intent.threshold),
        )
        .map_err(|_| Error::Unsupported)
    }
}

/// Shared negotiation fixtures, reusable by tests outside this crate.
#[cfg(any(test, feature = "test-support"))]
#[path = "participant_test_support.rs"]
pub mod test_support;

#[cfg(test)]
#[path = "participant_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "participant_delivery_tests.rs"]
mod delivery_tests;

#[cfg(test)]
#[path = "participant_network_tests.rs"]
mod network_tests;

#[cfg(test)]
#[path = "participant_socket_tests.rs"]
mod socket_tests;

#[cfg(test)]
#[path = "participant_p2mr_tests.rs"]
mod p2mr_tests;
