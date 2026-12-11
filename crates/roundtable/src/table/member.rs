//! Local coordinator for one negotiated table. The participant owns setup
//! messages and the certified agreement. Once activated, the wallet's own
//! publisher sends proposals and Bitcoin artifacts on the agreed relay set.

use crate::elapsed::Deadline as NativeDeadline;
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

mod formation_delivery;
mod maintenance;
mod proposal_comments;
mod proposals;
mod receive;
pub use proposal_comments::MemberProposalComment;
mod local_commands;
mod proposal_repair;
mod threshold_dispatch;
mod frost_session;
mod musig2_spend;
pub(crate) mod p2mr_spend;
#[cfg(test)]
mod p2mr_spend_tests;
pub use p2mr_spend::{P2mrApproval, P2mrBroadcast, P2mrPaymentRequest, P2mrProposalStatus};
mod spending;
pub use frost_session::FrostStatus;
mod delivery_read;
#[cfg(any(test, feature = "test-support"))]
pub use delivery_read::TallyDeliveryReadProbe;
pub(super) mod fixed_session;
mod signing_delivery;
pub use signing_delivery::{PaymentDelivery, PaymentDeliveryKind, PaymentDeliveryPhase};
mod fixed_status;
pub(super) mod tally;
pub use super::relays::RelaySets;
pub(crate) use spending::verified_account_contribution;
pub use spending::{
    BroadcastHandoff, MotionSnapshot, MotionState, ReviewedPayment, ReviewedScriptSpend,
    ScriptInputAssignment, SpendError, SpendReceipt, TallyProposalReadiness,
};
pub use tally::repair::{TallyRepairState, TallyRepairStatus};
pub use tally::status::{
    TallyAuthorStatus, TallyGroupStatus, TallyPaymentStatus, TallyReason, TallySessionStatus,
    TallyWorkState,
};
pub use tally::{
    TallyApprovalGuard, TallyApprovalReceipt, TallyAttemptRecord, TallyOwnedMember, TallyPeerRead,
    TallyPublicCompletion, TallyRetirement, TallyRetirementStatus, TallySessionPermit,
    TallySessionRefusal, TallySessionRegistry,
};
mod musig2_replacement;
pub use musig2_replacement::check_replacement_inputs;
mod musig2_status;
pub use musig2_status::{Musig2State, Musig2Status};

#[cfg(test)]
mod formation_tests;
#[cfg(test)]
mod storage_snapshot_tests;

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use roundtable_core::spend_verification::script::wsh::{Cosigner, Keychain};

use super::member_name::{InitialMemberName, MemberNameSnapshot};
use super::negotiation::OperatingPolicy;
use crate::motion::key_path::KeyPathPolicy;
use crate::addressing::TableStream;
use crate::crypto::stream::{Plane, PublisherKey, StreamError, StreamKey};
use crate::envelope::build::{build_wrap, BuildError};
use crate::envelope::payload::Payload;
mod names;
mod negotiated;
mod status_observation;
use crate::socket::courier::{Courier, CourierError};
use crate::socket::event::{Minted, Window};
use crate::socket::outbox::WorkSnapshot;
use crate::socket::seams::{Clock, Entropy, StreamSigner};
use crate::store::open::OpenRefusal;
use crate::store::orderings::{Ledger, LedgerError, OutboxRow};
use crate::table::cut::Cut;
use crate::table::formation::{Formation, Wave};
use crate::table::invitation::{self, Context, InvitationError};
use crate::table::meter::{Plane as MeterPlane, WrapMeter};
#[cfg(test)]
use crate::table::pump::absorb;
use crate::table::pump::{confirm_cursor, relay_list_hash, reseed_outbox_at, Absorbing};
use crate::table::runtime::{Runtime, RuntimeLink};
use crate::table::seams::{StoreLayout, WalletView};
pub use status_observation::StatusObservation;

/// Messages one turn will read per relay.
const TURN_BUDGET: usize = 32;
/// The seconds a sender may backdate a wrap; the standing request and the
/// backfill both start this far below the cursor.
const BACKDATE_MARGIN: u64 = 7_200;

/// Who this member is at which table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Identity {
    /// The founder-signed root every member's formation stream derives from.
    pub session_id: [u8; 32],
    /// Which wallet this table is.
    pub wallet_id: [u8; 32],
    /// The chain the table's coins live on.
    pub network: crate::Network,
    /// Members at the table, the founder included.
    pub members: usize,
    /// Signatures a spend needs.
    pub threshold: u16,
    /// This member's seat. Zero is the founder.
    pub my_slot: u8,
    /// When the table was created; bounds what the relay may deliver.
    pub table_created: u64,
}

impl Identity {
    /// Whether this member is the founder.
    #[must_use]
    pub const fn is_founder(&self) -> bool {
        self.my_slot == 0
    }
}

/// A verified private invitation and its public display facts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Invitation {
    /// The table, with `my_slot` set to the invitee's seat.
    pub identity: Identity,
    /// `StreamKey::commitment()` of the table plane's key.
    pub stream_commitment: [u8; 32],
    /// The table's name, authenticated by the context's `name_hash`.
    name: String,
    negotiated: super::negotiation::PrivateInvitation,
    context: Context,
    relay_sets: RelaySets,
}

impl Invitation {
    /// Canonical negotiation invitation, with a public summary for app display.
    pub fn from_negotiated(
        invitation: super::negotiation::PrivateInvitation,
    ) -> Result<Self, InvitationError> {
        let core = invitation
            .intent
            .intent()
            .map_err(|_| InvitationError::Malformed)?;
        let network = crate::Network::from_negotiation_chain(&core.chain)
            .ok_or(InvitationError::Malformed)?;
        let identity = Identity {
            session_id: core.id(),
            wallet_id: core.wallet,
            network,
            members: core.members as usize,
            threshold: core.threshold as u16,
            my_slot: invitation.seat,
            table_created: core.table_created,
        };
        let relay_sets = RelaySets::new(core.formation_routes.clone(), core.wallet_routes.clone())?;
        let context = new_context(
            &identity,
            XOnlyPublicKey::from_slice(&core.founder).map_err(|_| InvitationError::Malformed)?,
            core.root_commitment,
            &relay_sets,
            &core.name,
        )
        .map_err(|_| InvitationError::Malformed)?;
        Ok(Self {
            identity,
            stream_commitment: core.root_commitment,
            name: core.name.clone(),
            negotiated: invitation,
            context,
            relay_sets,
        })
    }
    /// The authenticated, confidential capability for this seat.
    pub fn negotiated(&self) -> &super::negotiation::PrivateInvitation {
        &self.negotiated
    }

    /// Context authenticated by the signed intent.
    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }

    /// The table's name, already checked against the context's commitment.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Authenticate a confidential negotiation invitation.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvitationError> {
        Self::from_negotiated(
            super::negotiation::PrivateInvitation::decode(bytes)
                .map_err(|_| InvitationError::Malformed)?,
        )
    }

    /// Formation endpoints authenticated by the founder's grant.
    #[must_use]
    pub fn relays(&self) -> &[String] {
        self.formation_relays()
    }

    /// Both ordered relay lists authenticated by the founder's grant.
    #[must_use]
    pub fn relay_sets(&self) -> &RelaySets {
        &self.relay_sets
    }

    /// Endpoints used until all formation publications are acknowledged.
    #[must_use]
    pub fn formation_relays(&self) -> &[String] {
        self.relay_sets.formation()
    }

    /// Endpoints used for the formed wallet's ongoing messages.
    #[must_use]
    pub fn wallet_relays(&self) -> &[String] {
        self.relay_sets.wallet()
    }
}

/// The key a member seals with.
///
/// Never the wallet's signing key. It signs seals inside wraps and nothing on
/// the wire carries it: the relay sees the stream key.
pub struct SealKey {
    keypair: Keypair,
    secret: SecretKey,
}

impl SealKey {
    /// From a secret the caller holds.
    #[must_use]
    pub fn from_secret(secret: SecretKey) -> Self {
        let secp = Secp256k1::new();
        Self {
            keypair: Keypair::from_secret_key(&secp, &secret),
            secret,
        }
    }

    /// The public half, as a seal author appears to peers.
    #[must_use]
    pub fn public(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }
}

impl fmt::Debug for SealKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SealKey(..)")
    }
}

impl StreamSigner for SealKey {
    fn public(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }

    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.keypair)
                .serialize(),
        )
    }
}

/// The account key this member brings to the table's policy.
///
/// The seal key says who sent a message; this says which key signs spends.
/// Kept apart on purpose: nothing on the wire carries either, but the seal
/// key is minted for the table and this one is the wallet's.
pub struct AccountKey {
    public: Cosigner,
    wallet: std::sync::Arc<dyn crate::wallet_signer::WalletAccount>,
    #[cfg(any(test, feature = "test-support"))]
    test_key: Option<Xpriv>,
}

impl AccountKey {
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            public: self.public.clone(),
            wallet: self.wallet.clone(),
            #[cfg(any(test, feature = "test-support"))]
            test_key: self.test_key,
        }
    }
    /// From the account-level private key and where it was derived from.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new(
        master_fingerprint: Fingerprint,
        account_derivation: DerivationPath,
        xpriv: Xpriv,
    ) -> Self {
        let public = Xpub::from_priv(&Secp256k1::new(), &xpriv);
        let mut account = Self::with_wallet(
            master_fingerprint,
            account_derivation,
            public,
            std::sync::Arc::new(xpriv.private_key),
        );
        account.test_key = Some(xpriv);
        account
    }

    /// Bind the member's public account to the wallet that manages threshold signing.
    #[must_use]
    pub fn with_wallet(
        master_fingerprint: Fingerprint,
        account_derivation: DerivationPath,
        xpub: Xpub,
        wallet: std::sync::Arc<dyn crate::wallet_signer::WalletAccount>,
    ) -> Self {
        Self {
            public: Cosigner::new(master_fingerprint, account_derivation, xpub),
            wallet,
            #[cfg(any(test, feature = "test-support"))]
            test_key: None,
        }
    }

    pub(super) fn wallet_signer(&self) -> &dyn crate::wallet_signer::WalletAccount {
        self.wallet.as_ref()
    }
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn software_key(&self) -> Option<&Xpriv> {
        self.test_key.as_ref()
    }
    /// The public cosigner this account is at the table.
    #[must_use]
    pub fn cosigner(&self) -> Cosigner {
        self.public.clone()
    }
}

impl fmt::Debug for AccountKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "AccountKey({})",
            self.public.master_fingerprint()
        )
    }
}

/// Unpredictable bytes from the operating system.
///
/// Uses the shared fallible platform adapter and reports rather than guesses
/// on failure: a subscription identifier or a sealing nonce from a predictable
/// source is worse than a turn that does nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        crate::entropy::fill(bytes).ok()
    }
}

/// Why a member could not be created, joined or opened.
#[derive(Debug)]
pub enum OpenError {
    /// The store refused, most often because another process holds the lease.
    Store(OpenRefusal),
    /// An ordering failed.
    Ledger(LedgerError),
    /// A stream key could not be derived.
    Stream(StreamError),
    /// The relay list is empty or too wide.
    Courier(CourierError),
    /// The identity says one thing and the store another.
    IdentityMismatch,
    /// The table name is empty, untrimmed, over-long, or holds a control character.
    BadName,
    /// Joining minted and stored a wrap, and that step failed.
    Drive(DriveError),
}

impl From<DriveError> for OpenError {
    fn from(error: DriveError) -> Self {
        Self::Drive(error)
    }
}

/// Why a turn failed.
#[derive(Debug)]
pub enum DriveError {
    /// An ordering failed.
    Ledger(LedgerError),
    /// A wallet message could not be minted.
    Build(BuildError),
    /// A sealed `table_root` could not be opened, or one could not be sealed.
    Seal,
    /// Stored proposal evidence failed authorization or decoding.
    InvalidArtifact,
}

impl From<LedgerError> for DriveError {
    fn from(error: LedgerError) -> Self {
        Self::Ledger(error)
    }
}

impl From<BuildError> for DriveError {
    fn from(error: BuildError) -> Self {
        Self::Build(error)
    }
}

/// What one turn did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Drive {
    /// New pending peer motions deferred by the bounded intake quota.
    pub pending_capacity: usize,
    /// Messages this table acted on.
    pub arrivals: usize,
    /// Wraps every relay has now taken.
    pub published: usize,
    /// Relays not currently reachable.
    pub relays_down: usize,
    /// Relays that answered and refused this table's key.
    pub relays_refused: usize,
    /// The read budget was exhausted: there is more waiting, drive again now.
    pub cooperative_yield: bool,
    /// The plane this member is on after the turn.
    pub plane: Plane,
}

/// What a member can show without touching the network.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// These are advisory retained facts while a known journal effect is
    /// pending. They authorize no command; wait for completion before reading
    /// the store. A missing/lost completion instead sets `reopen_required`.
    pub storage_pending: bool,
    /// A persistence outcome was uncertain; discard this member and reopen.
    pub reopen_required: bool,
    /// Where formation has got to.
    pub wave: Wave,
    /// The plane this member reads.
    pub plane: Plane,
    /// The draft every member must derive identically, once one exists.
    pub draft: Option<[u8; 32]>,
    /// Whether this member knows the table's root, and so can reach its plane.
    pub table_root_known: bool,
    /// The table's descriptor, once the roster fixed it.
    pub descriptor: Option<String>,
    /// The first receive address, once every member has approved.
    ///
    /// Unavailable until Formed: an address shown before the last approval
    /// is an address for a table that may not exist.
    pub address: Option<String>,
    /// Wraps still owed to some relay.
    pub owed_wraps: usize,
    /// Relays this member was given.
    pub relays: usize,
    /// Relays that refused this table's key, which waiting will not fix.
    pub relays_refused: usize,
    /// Relays not reachable at the last turn.
    pub relays_down: usize,
    /// Retryable and blocked publication obligations, independently of payment phase.
    pub work: WorkSnapshot,
    /// Passive native availability work, separate from original obligations.
    pub maintenance: crate::table::republication::MaintenanceSnapshot,
}

/// The relay list to which bounded connection diagnostics refer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayDiagnosticPurpose {
    /// Invitation formation message transport.
    Formation,
    /// Formed wallet message transport.
    Wallet,
    /// Negotiated refusal evidence transport.
    Cancellation,
}

/// Connection observations grouped by their configured relay list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayDiagnosticGroup {
    /// The purpose determines how each relay slot is interpreted.
    pub purpose: RelayDiagnosticPurpose,
    /// At most eight process-local slot observations, in configured order.
    pub relays: Vec<crate::socket::courier::RelayDiagnostic>,
}

/// One member of one table.
pub struct Member {
    negotiation: Option<negotiated::Owner>,
    identity: Identity,
    context: Context,
    /// Checked against `context.name_hash` every time it is loaded.
    name: String,
    initial_name: Option<InitialMemberName>,
    seal: SealKey,
    publisher: PublisherKey,
    /// Verified public identities in seat order; installed with durable claims.
    publishers: Vec<XOnlyPublicKey>,
    account: AccountKey,
    stream: StreamKey,
    plane: Plane,
    table_root: Option<[u8; 32]>,
    courier: Courier<TableStream, RuntimeLink>,
    runtime: Runtime,
    ledger: Ledger,
    formation: Formation,
    certified: bool,
    operating_policy: Option<OperatingPolicy>,

    tally: Option<tally::State>,
    receive_job: Option<receive::Job>,
    receive_receipts: Option<crate::store::TallyIntakeReceipts>,
    fixed_offer_after: u8,
    fixed_inbox_after: u8,
    fixed_work_after: Option<bitcoin::Txid>,
    signing_delivery_after: Option<bitcoin::Txid>,
    signing_activation_cursor: Option<(u64, Option<[u8; 32]>)>,
    fixed_session_turn: BTreeMap<bitcoin::Txid, u8>,
    retired_signer_read: Option<Box<fixed_status::retired_read::RetiredRead>>,
    held_display: fixed_status::retired_read::held::Displays,
    fixed_manifest_cache: fixed_session::ManifestCache,
    fixed_inbox_check: Option<Box<fixed_session::InboxCheck>>,
    fixed_public_after: Option<bitcoin::Txid>,
    frost_scope: Option<crate::motion::frost_scope::Scope>,
    frost_share: Option<std::sync::Arc<dyn crate::wallet_signer::FrostWallet>>,
    relay_sets: RelaySets,
    // Active-plane cache: relay indexes and ACK masks always refer to this list.
    relays: Vec<String>,
    relay_list_hash: [u8; 32],
    meter: WrapMeter,
    /// Authenticated coordination key and original negotiated claim, by seat.
    joins: BTreeMap<u8, (XOnlyPublicKey, Vec<u8>)>,
    approved: bool,
    last_down: usize,
    /// A consumed but deferred range must be replayed before any later cursor
    /// proof is accepted. The durable cursor remains the restart authority.
    receive_retry_at: Option<u64>,
    spend_cache: spending::SpendCache,
    p2mr: p2mr_spend::Slot,
    delivery_seals: signing_delivery::DeliverySealCache,
    /// The configuration this seat sealed its setup on. It is read once:
    /// sealed setup never changes again.
    formed_configuration: std::cell::OnceCell<super::negotiation::Configuration>,
    advisory_snapshot: std::cell::RefCell<Option<Snapshot>>,
}

impl fmt::Debug for Member {
    /// Says which seat and which plane, and nothing about keys or relays.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "Member {{ slot: {}, plane: {:?}, wave: {:?} }}",
            self.identity.my_slot,
            self.plane,
            self.formation.wave()
        )
    }
}

/// The commitment formation uses for a seat, a draft, or an approval.
fn new_context(
    identity: &Identity,
    founder: XOnlyPublicKey,
    stream_commitment: [u8; 32],
    relay_sets: &RelaySets,
    name: &str,
) -> Result<Context, OpenError> {
    invitation::validate_table_name(name).map_err(|_| OpenError::BadName)?;
    let context = Context {
        session_id: identity.session_id,
        wallet_id: identity.wallet_id,
        network: identity.network,
        members: u16::try_from(identity.members).map_err(|_| OpenError::IdentityMismatch)?,
        threshold: identity.threshold,
        table_created: identity.table_created,
        stream_commitment,
        founder,
        formation_relay_list_hash: relay_list_hash(relay_sets.formation()),
        wallet_relay_list_hash: relay_list_hash(relay_sets.wallet()),
        name_hash: invitation::table_name_hash(name),
    };
    context
        .validate()
        .map_err(|_| OpenError::IdentityMismatch)?;
    Ok(context)
}

impl Member {
    /// Whether the complete formation certificate has been durably accepted.
    pub fn is_certified(&self) -> bool {
        self.certified
    }

    /// Whether an authenticated refusal stopped this formation attempt.
    pub fn is_cancelled(&self) -> bool {
        matches!(self.formation.wave(), Wave::Cancelled { .. })
    }

    /// Identity of the protected local history used to bind command receipts.
    pub fn command_history_identity(&self) -> Result<[u8; 32], SpendError> {
        self.ensure_usable()?;
        Ok(self.ledger.history_identity())
    }

    /// Adopt this logical member without creating a new physical connection.
    /// Every lane, including formation notices, captures this generation.
    pub fn set_transport_authority(&mut self, authority: crate::socket::hub::Authority) {
        self.set_transport_authorities(authority.clone(), authority, false);
    }
    /// Separately scope ordinary wallet work and negotiated formation work.
    /// Foreground formation may outlive its durable background lease; its
    /// authority must be revoked on UI hide as well as owner stop. Hosts should
    /// supply distinct authorities so replacing one does not retire the other.
    pub fn set_transport_authorities(
        &mut self,
        ordinary: crate::socket::hub::Authority,
        formation: crate::socket::hub::Authority,
        foreground: bool,
    ) {
        if self.runtime.set_authority(ordinary.clone()) {
            if let Some(tally) = &mut self.tally {
                tally.disconnect();
            }
            self.courier.detach_transport(self.runtime.now_unix());
        }
        if let Some(owner) = &mut self.negotiation {
            if foreground {
                owner
                    .participant
                    .set_foreground_transport_authority(formation);
            } else {
                owner.participant.set_transport_authority(formation);
            }
        }
    }
    /// The table's name, as approved by every member's formation context.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Complete immutable context for retained notification owners.
    #[must_use]
    pub fn context(&self) -> &Context {
        &self.context
    }
    /// Both relay lists authenticated during formation.
    #[must_use]
    pub fn relay_sets(&self) -> &RelaySets {
        &self.relay_sets
    }

    /// Check the durable owner's health before any domain operation.
    pub(super) fn ensure_usable(&self) -> Result<(), LedgerError> {
        if self.receive_job.is_some()
            || self
                .tally
                .as_ref()
                .is_some_and(|state| state.completion_pending())
        {
            return Err(LedgerError::Pending);
        }
        if let Some(owner) = &self.negotiation {
            owner
                .participant
                .check_store()
                .map_err(|_| LedgerError::ReopenRequired)?;
        }
        self.ledger.ensure_usable()
    }

    fn courier_for(
        plane: Plane,
        identity: &Identity,
        table_root: Option<[u8; 32]>,
        local_publisher: XOnlyPublicKey,
        publishers: Vec<XOnlyPublicKey>,
        relays: &[String],
        ledger: &Ledger,
        now: u64,
    ) -> Result<(StreamKey, Courier<TableStream, RuntimeLink>), OpenError> {
        let root = match plane {
            Plane::Formation => identity.session_id,
            Plane::Table => table_root.ok_or(OpenError::IdentityMismatch)?,
        };
        let stream =
            StreamKey::derive(plane, &root, &identity.wallet_id).map_err(OpenError::Stream)?;
        let cursor = ledger
            .cursor(plane)
            .map_err(OpenError::Ledger)?
            .unwrap_or(identity.table_created);
        let mut courier = Courier::new(
            match plane {
                Plane::Formation => stream.addressing(),
                Plane::Table => TableStream::participants(local_publisher, publishers)
                    .map_err(|_| OpenError::IdentityMismatch)?,
            },
            relays.to_vec(),
            cursor,
            Window {
                table_created: identity.table_created,
                backdate_margin: BACKDATE_MARGIN,
                now,
            },
        )
        .map_err(OpenError::Courier)?;
        if plane == Plane::Table && ledger.tally_policy().map_err(OpenError::Ledger)?.is_some() {
            courier.enable_tally_index();
        }
        if plane == Plane::Table {
            courier.restore_recovery(
                &identity.wallet_id,
                &ledger.recovery_checkpoints().map_err(OpenError::Ledger)?,
                now,
            );
        }
        Ok((stream, courier))
    }

    /// Advance the negotiated participant and the operating wallet.
    pub fn drive_once(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
    ) -> Result<Drive, DriveError> {
        self.drive_once_inner(wallet, clock, now, None, true)
    }

    /// A wallet delivery turn with a host-owned monotonic deadline. Already
    /// received data still reaches F3; no further I/O/private work starts after
    /// the budget. Filesystem completion is not a hard real-time operation.
    pub fn drive_once_until(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
        deadline: NativeDeadline,
    ) -> Result<Drive, DriveError> {
        self.drive_once_inner(wallet, clock, now, Some(deadline), false)
    }

    /// A bounded turn that also services retained formation publications after
    /// this seat has formed. Both formation lanes and the table share `deadline`.
    pub fn drive_once_including_formation_until(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
        deadline: NativeDeadline,
    ) -> Result<Drive, DriveError> {
        self.drive_once_inner(wallet, clock, now, Some(deadline), true)
    }

    fn drive_once_inner(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
        deadline: Option<NativeDeadline>,
        include_formation: bool,
    ) -> Result<Drive, DriveError> {
        if !self.poll_tally_storage_completion().map_err(|e| match e {
            SpendError::Store(e) => DriveError::Ledger(e),
            _ => DriveError::Ledger(LedgerError::ReopenRequired),
        })? {
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        self.ensure_usable()?;
        if deadline.is_some_and(|end| end.remaining().is_err()) {
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: 0,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        if self
            .tally
            .as_ref()
            .is_some_and(tally::State::supply_local_pending)
        {
            // Resume the original supply observation/allocation before a relay
            // wait can age its chain view or a projection changes its revision.
            // This is a new admitted driver turn, never receipt adoption.
            if let Err(SpendError::Store(error)) = self.tally_prime_supply(now, None) {
                return Err(DriveError::Ledger(error));
            }
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        if self.plane == Plane::Table {
            self.ensure_payment_configuration()
                .map_err(DriveError::Ledger)?;
        }
        if self.negotiation.is_some() && (include_formation || self.plane != Plane::Table) {
            self.drive_negotiation_until(now, deadline)?;
            if self.plane != Plane::Table
                || self.formation.is_stopped()
                || deadline.is_some_and(|end| end.remaining().is_err())
            {
                let (relays_down, relays_refused) = self
                    .negotiation
                    .as_ref()
                    .map_or((0, 0), |owner| owner.participant.relay_health());
                return Ok(Drive {
                    pending_capacity: 0,
                    arrivals: 0,
                    published: 0,
                    relays_down,
                    relays_refused,
                    cooperative_yield: deadline.is_some_and(|end| end.remaining().is_err()),
                    plane: self.plane,
                });
            }
        }
        if deadline.is_some_and(|end| end.remaining().is_err()) {
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        let private_target = self.tally_private_target().map_err(|e| match e {
            SpendError::Store(e) => DriveError::Ledger(e),
            _ => DriveError::Ledger(LedgerError::ProposalIneligible),
        })?;
        if private_target.is_some_and(|(txid, _)| !self.ledger.musig2_chain_fresh(&txid))
            && self.tally_local_continuation_ready()
        {
            // The original local observation is still live, but the separate
            // payment-chain acquisition must run before private work. A general
            // courier/receive turn can commit SQL bookkeeping and invalidate
            // that held observation. Yield without performing either kind of
            // work. Original expiry, revocation or lifecycle closure releases
            // this priority; this hint grants and renews no signing authority.
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        if private_target.is_some_and(|(txid, _)| self.ledger.musig2_chain_fresh(&txid)) {
            // Resume the original vector before a relay wait can age its fresh
            // chain observation. Lifecycle maintenance still precedes entry.
            self.maintain_proposals(now).map_err(|e| match e {
                SpendError::Store(e) => DriveError::Ledger(e),
                _ => DriveError::Ledger(LedgerError::ProposalIneligible),
            })?;
            let waiting_for_peer = match self.fixed_progress_pending(wallet, now) {
                Err(SpendError::SigningRouteBlocked) => !self.tally_local_continuation_ready(),
                Err(SpendError::Store(error)) if error != LedgerError::Capacity => {
                    return Err(error.into());
                }
                _ => false,
            };
            if !waiting_for_peer {
                return Ok(Drive {
                    pending_capacity: 0,
                    arrivals: 0,
                    published: 0,
                    relays_down: self.last_down,
                    relays_refused: 0,
                    cooperative_yield: true,
                    plane: self.plane,
                });
            }
            // A retained consent with an unavailable route needs public peer
            // evidence. Keep that exact approval, but let ordinary receive work
            // observe a late contribution instead of retrying it forever.
            // A live local observation still keeps its original priority.
        }
        if self.tally_signing_receipt_ready()
            && self.poll_tally_signing_read(now).map_err(|e| match e {
                SpendError::Store(e) => DriveError::Ledger(e),
                _ => DriveError::Ledger(LedgerError::ProposalIneligible),
            })?
        {
            // One saved receipt, under the original read's owner and deadline.
            // Stop before binding, confirmation writes or private computation.
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        if self.tally_peer_receipt_ready()
            && self.poll_tally_peer_read(now).map_err(|e| match e {
                SpendError::Store(e) => DriveError::Ledger(e),
                _ => DriveError::Ledger(LedgerError::ProposalIneligible),
            })?
        {
            // Resume one saved original before another broad courier pass.
            // This cannot start discovery or extend the existing read's life.
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        if self.tally_supply_receipt_ready()
            && self
                .poll_tally_supply_exchange_read(now)
                .map_err(|e| match e {
                    SpendError::Store(e) => DriveError::Ledger(e),
                    _ => DriveError::Ledger(LedgerError::ProposalIneligible),
                })?
        {
            // Finish one saved supply observation before another courier pass.
            // Allocation and activation still await their original chain gates.
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: true,
                plane: self.plane,
            });
        }
        let result = self.drive_turn(wallet, clock, now, deadline);
        if result.is_ok() && self.plane == Plane::Table && !self.storage_pending() {
            // Publish a fully initialized table at the formation handoff, so
            // receive-first peers and their later pure reviews share its identity.
            self.ensure_payment_configuration()
                .map_err(DriveError::Ledger)?;
        }
        if result.is_err() {
            self.tally_interrupt_repair();
            // This courier has its own cursor and may already have consumed
            // frames. Recreate it from durable delivery state after rollback.
        }
        if result.is_err() && self.ensure_usable().is_ok() && !self.formation.is_stopped() {
            // The courier already consumed socket messages and publication
            // outcomes. A known durable rollback must rewind those ephemeral
            // effects to the committed cursor/outbox before an in-process retry.
            let restored = Self::courier_for(
                self.plane,
                &self.identity,
                self.table_root,
                self.publisher.public(),
                self.publisher_roster(),
                &self.relays,
                &self.ledger,
                now,
            )
            .and_then(|(stream, mut courier)| {
                reseed_outbox_at(
                    &self.ledger,
                    &mut courier,
                    self.plane,
                    &self.relay_list_hash,
                    now,
                )
                .map_err(OpenError::Ledger)?;
                Ok((stream, courier))
            });
            match restored {
                Ok((stream, mut courier)) => {
                    if self.plane == Plane::Table
                        && matches!(self.operating_policy, Some(OperatingPolicy::P2mr { .. }))
                    {
                        courier.enable_tally_index();
                    }
                    self.stream = stream;
                    self.courier = courier;
                }
                Err(_) => {
                    self.ledger.require_reopen();
                    return Err(LedgerError::ReopenRequired.into());
                }
            }
        }
        result
    }

    fn drive_turn(
        &mut self,
        wallet: &impl WalletView,
        clock: &impl Clock,
        now: u64,
        deadline: Option<NativeDeadline>,
    ) -> Result<Drive, DriveError> {
        let turn_started = crate::elapsed::Instant::now().map_err(|_| LedgerError::Io)?;
        if self.plane != Plane::Table {
            return Err(DriveError::Seal);
        }
        if matches!(self.formation.wave(), Wave::Inconsistent) {
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: 0,
                relays_refused: 0,
                cooperative_yield: false,
                plane: self.plane,
            });
        }
        if self.is_cancelled() || deadline.is_some_and(|end| end.remaining().is_err()) {
            return Ok(Drive {
                pending_capacity: 0,
                arrivals: 0,
                published: 0,
                relays_down: self.last_down,
                relays_refused: 0,
                cooperative_yield: deadline.is_some_and(|end| end.remaining().is_err()),
                plane: self.plane,
            });
        }
        self.refresh_formation_execution(now)?;
        self.ledger
            .set_maintenance_context(self.publisher.public().serialize(), now);
        self.maintain_proposals(now).map_err(|error| match error {
            SpendError::Store(error) => DriveError::Ledger(error),
            _ => DriveError::Ledger(LedgerError::ProposalIneligible),
        })?;
        if self.plane == Plane::Table {
            reseed_outbox_at(
                &self.ledger,
                &mut self.courier,
                self.plane,
                &self.relay_list_hash,
                now,
            )?;
        }
        self.drive_maintenance(now)?;
        let _ = clock;
        if self
            .receive_retry_at
            .is_some_and(|retry_at| now >= retry_at)
        {
            self.receive_retry_at = None;
        }
        self.ledger.expire_signing_delivery(now)?;
        self.gate_proposal_sends(now.max(self.runtime.now_unix()))?;
        // A Post-quantum table's device records and background signing take one bounded
        // step each turn. Only storage failures stop the turn; anything else is retried.
        for step in [
            self.p2mr_maintain_devices(now),
            self.p2mr_retry_held(wallet, now),
            self.p2mr_drive_signing(wallet, now),
        ] {
            if let Err(SpendError::Store(error)) = step {
                return Err(error.into());
            }
        }
        // A Post-quantum table's wraps are owed from its own P2MR database, which the member
        // store's outbox and its send gate do not know: hand them back for this turn's pump.
        self.p2mr_publish_owed()?;
        // Local maintenance and table I/O have separate bounded work budgets.
        // A cold DNS/TCP/TLS/WebSocket handshake cannot span courier turns, so
        // repeated expensive local work must not shorten every connection try.
        let slice = NativeDeadline::after(Duration::from_secs(4)).map_err(|_| LedgerError::Io)?;
        let until = deadline.map_or(slice, |end| end.intersect(slice));
        self.tally_trace_chain("courier-before");
        let progress = self.runtime.pump_until(
            &mut self.courier,
            match self.plane {
                Plane::Formation => &self.stream as &dyn StreamSigner,
                Plane::Table => &self.publisher as &dyn StreamSigner,
            },
            TURN_BUDGET,
            crate::socket::seams::Deadline::from_bound(until),
        );
        self.tally_trace_chain("courier-after");
        let turn = receive::ReceiveTurn {
            progress,
            now,
            deadline,
            turn_started,
            mode: receive::ReceiveMode::Full,
        };
        if self.tally.is_some() && self.plane == Plane::Table {
            return Ok(self.queue_receive(turn));
        }
        self.receive_turn(
            wallet,
            turn,
            None,
        )
    }

    /// Act on one formation message.
    #[cfg(any(test, feature = "test-support"))]
    pub fn mint_for_test(&mut self, payload: &Payload, now: u64) -> Result<Minted, DriveError> {
        self.mint(payload, now)
    }

    /// Test-only forwarding of an authenticated retained seal. Only the outer
    /// carrier is new; no original action, timestamp or threshold signature is
    /// recreated, and this method neither publishes nor changes the ledger.
    #[cfg(any(test, feature = "test-support"))]
    pub fn rewrap_retained_for_test(
        &mut self,
        seal: &[u8],
        now: u64,
    ) -> Result<Minted, DriveError> {
        Ok(crate::envelope::build::wrap_retained_seal(
            &self.stream,
            &self.publisher,
            &self.identity.wallet_id,
            seal,
            now,
            &mut self.runtime,
        )?)
    }

    pub(crate) fn mint(&mut self, payload: &Payload, now: u64) -> Result<Minted, DriveError> {
        if self.plane != Plane::Table {
            return Err(DriveError::Seal);
        }
        let minted = build_wrap(
            &self.stream,
            &self.publisher,
            &self.seal,
            payload,
            &self.identity.wallet_id,
            now.saturating_sub(60),
            &mut self.runtime,
        )?;
        self.meter.minted(MeterPlane::Table, minted.id);
        Ok(minted)
    }

    /// Bounded runtime observations; no persistence or network access occurs.
    /// Reconstructing a courier starts a new diagnostic lifetime. Durable ACKs
    /// and protocol state remain separately owned by the ledger.
    #[must_use]
    pub fn relay_diagnostics(&self) -> Vec<RelayDiagnosticGroup> {
        if let Some(owner) = &self.negotiation {
            let mut groups = owner.participant.relay_diagnostics();
            if self.plane == Plane::Table {
                groups.push(RelayDiagnosticGroup {
                    purpose: RelayDiagnosticPurpose::Wallet,
                    relays: self.courier.diagnostics(),
                });
            }
            return groups;
        }
        let mut groups = Vec::with_capacity(2);
        if !self.is_cancelled() {
            groups.push(RelayDiagnosticGroup {
                purpose: if self.plane == Plane::Table {
                    RelayDiagnosticPurpose::Wallet
                } else {
                    RelayDiagnosticPurpose::Formation
                },
                relays: self.courier.diagnostics(),
            });
        }
        groups
    }

    /// What this member can show, without the network.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        self.snapshot_at(self.runtime.now_unix())
    }

    /// A known journal write/receipt is still owned. Do not access storage or
    /// interpret a refusal as missing history until its completion is delivered.
    #[must_use]
    pub fn storage_pending(&self) -> bool {
        self.ensure_usable() == Err(LedgerError::Pending)
    }

    /// Project durable state at the caller's current operation time.
    #[must_use]
    pub fn snapshot_at(&self, now: u64) -> Snapshot {
        self.snapshot_observing_at(now, None)
    }

    fn snapshot_observing_at(
        &self,
        now: u64,
        negotiation: Option<&mut status_observation::NegotiationRead>,
    ) -> Snapshot {
        let storage_pending = self.storage_pending();
        #[cfg(any(test, feature = "test-support"))]
        if std::env::var_os("MDK_TALLY_TRACE").is_some() {
            // This owner reads its own connection. Never read a pending store
            // or substitute a stale/failed snapshot's zero. Mint count binds
            // the observation to this process's public publication history.
            let counts = (!storage_pending)
                .then(|| {
                    self.ledger
                        .qualification_outbox_count()
                        .ok()
                        .zip(crate::envelope::publication_observer::count().ok())
                })
                .flatten();
            let (pending, minted) = counts.map_or_else(
                || ("unavailable".into(), "unavailable".into()),
                |(pending, minted)| (pending.to_string(), minted.to_string()),
            );
            eprintln!(
                "Tally publication queue: wallet={} owner={} minted={} pending={}",
                crate::socket::event::lower_hex(&self.identity.wallet_id),
                self.identity.my_slot,
                minted,
                pending,
            );
        }
        if storage_pending {
            let mut snapshot =
                self.advisory_snapshot
                    .borrow()
                    .clone()
                    .unwrap_or_else(|| Snapshot {
                        storage_pending: true,
                        reopen_required: false,
                        wave: self.formation.wave(),
                        plane: self.plane,
                        draft: self.formation.draft(),
                        table_root_known: self.table_root.is_some(),
                        descriptor: None,
                        address: None,
                        owed_wraps: 0,
                        relays: self.relays.len(),
                        relays_refused: 0,
                        relays_down: self.last_down,
                        work: WorkSnapshot::default(),
                        maintenance: crate::table::republication::MaintenanceSnapshot::default(),
                    });
            snapshot.storage_pending = true;
            // A short local wake only polls completion; no relay retry or
            // private deadline is renewed by an advisory snapshot.
            let wake = now.saturating_add(1);
            snapshot.work.next_wakeup_unix = Some(
                snapshot
                    .work
                    .next_wakeup_unix
                    .map_or(wake, |old| old.min(wake)),
            );
            return snapshot;
        }
        let maintenance = fixed_session::measure_public_work("snapshot-maintenance", || {
            self.maintenance_status(now)
        })
        .unwrap_or_else(|_| {
            self.ledger.require_reopen();
            crate::table::republication::MaintenanceSnapshot::default()
        });
        let proposal_work = if self.plane == Plane::Table {
            fixed_session::measure_public_work("snapshot-proposal-outbox", || {
                self.ledger.proposal_outbox_status(
                    now,
                    &self.courier.publication_events(),
                    self.relays.len() as u8,
                )
            })
            .map_err(|_| self.ledger.require_reopen())
            .ok()
        } else {
            None
        };
        let reopen_required = self.ensure_usable().is_err();
        // Negotiated setup/control own the actual sockets. The placeholder
        // wallet courier has no observations until the table plane opens.
        let formation_health = (self.plane == Plane::Formation)
            .then(|| {
                self.negotiation
                    .as_ref()
                    .map(|owner| owner.participant.relay_health())
            })
            .flatten();
        let display_policy = match self.operating_policy.as_ref() {
            Some(OperatingPolicy::KeyPath(KeyPathPolicy::Frost(_)))
                if self.frost_policy().is_none() =>
            {
                None
            }
            policy => policy,
        };
        let snapshot = fixed_session::measure_public_work("snapshot-fields", || Snapshot {
            storage_pending: false,
            maintenance,
            reopen_required,
            wave: self.formation.wave(),
            plane: self.plane,
            draft: self.formation.draft(),
            table_root_known: self.table_root.is_some(),
            descriptor: display_policy
                .and_then(|policy| policy.descriptor(Keychain::External).map(str::to_owned)),
            address: display_policy
                .filter(|_| !reopen_required && self.formation.may_show_address())
                .and_then(|policy| policy.address(Keychain::External, 0))
                .map(|address| address.to_string()),
            owed_wraps: proposal_work.as_ref().map_or_else(
                || self.courier.outbox().len(),
                |status| usize::try_from(status.owed).unwrap_or(usize::MAX),
            ),
            relays: self.relays.len(),
            relays_refused: if let Some((_, refused)) = formation_health {
                refused
            } else {
                self.courier.disowned_relays().len()
            },
            relays_down: formation_health.map_or(self.last_down, |(down, _)| down),
            work: {
                let mut work = if self.is_cancelled() || formation_health.is_some() {
                    // The negotiated owner contributes its actual lane deadline
                    // through negotiation work below; the placeholder must not add
                    // an immediate reconnect deadline on every snapshot.
                    WorkSnapshot::default()
                } else {
                    self.courier.work(now)
                };
                if let Some(status) = &proposal_work {
                    work.pending_publications =
                        usize::try_from(status.pending_publications).unwrap_or(usize::MAX);
                    work.blocked_publications =
                        usize::try_from(status.blocked_publications).unwrap_or(usize::MAX);
                    work.pending_maintenance =
                        usize::try_from(status.pending_maintenance).unwrap_or(usize::MAX);
                    work.blocked_maintenance =
                        usize::try_from(status.blocked_maintenance).unwrap_or(usize::MAX);
                    work.next_wakeup_unix = work
                        .next_wakeup_unix
                        .into_iter()
                        .chain(status.next_due.map(|due| due.max(now.saturating_add(1))))
                        .min();
                }
                if let Some(due) = self.tally_next_wake(now) {
                    work.pending_maintenance = work.pending_maintenance.saturating_add(1);
                    work.next_wakeup_unix =
                        work.next_wakeup_unix.into_iter().chain(Some(due)).min();
                }
                // An uncertain wallet write already requires reopening. Do
                // not read the independent formation store for more advice.
                let negotiation_work = if reopen_required {
                    WorkSnapshot::default()
                } else {
                    self.negotiation_work_observed(now, negotiation)
                };
                work.pending_publications += negotiation_work.pending_publications;
                work.next_wakeup_unix = work
                    .next_wakeup_unix
                    .into_iter()
                    .chain(negotiation_work.next_wakeup_unix)
                    .min();
                work
            },
        });
        *self.advisory_snapshot.borrow_mut() = Some(snapshot.clone());
        snapshot
    }

    /// Distinct wraps this member has minted, by plane.
    #[must_use]
    pub fn meter(&self) -> &WrapMeter {
        &self.meter
    }

    /// The stream this member currently reads and writes.
    #[must_use]
    pub fn stream(&self) -> &StreamKey {
        &self.stream
    }

    /// This member's seal key, as peers attribute its messages.
    #[must_use]
    pub fn seal_public(&self) -> XOnlyPublicKey {
        self.seal.public()
    }

    /// This participant's table-scoped outer publishing identity.
    #[must_use]
    pub fn publisher_public(&self) -> XOnlyPublicKey {
        self.publisher.public()
    }

    /// The unanimously certified publishers in original seat order.
    ///
    /// A partial roster is never exposed as authority. Reopening verifies the
    /// same exact claims and formation commitment before reaching this state.
    #[must_use]
    pub fn publisher_roster(&self) -> Vec<XOnlyPublicKey> {
        if self.formation.wave() != Wave::Formed || self.ensure_usable().is_err() {
            return Vec::new();
        }
        self.publishers.clone()
    }

    /// Which plane this member is on.
    #[must_use]
    pub fn plane(&self) -> Plane {
        self.plane
    }

    /// Where formation has got to.
    #[must_use]
    pub fn formation(&self) -> &Formation {
        &self.formation
    }

    /// Who this member is.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Immutable identifiers from this already-opened native Member and its
    /// protected history. This is a label, not current-store validation or
    /// signing authority; pending protocol writes do not change these values.
    pub fn runtime_scope(
        &self,
    ) -> Result<crate::runtime::identity::Scope, crate::runtime::identity::IdentityError> {
        crate::runtime::identity::Scope::new(
            self.identity.network,
            self.identity.wallet_id,
            self.publisher.public().serialize(),
            self.ledger.history_identity(),
        )
    }
}

#[cfg(test)]
#[path = "../../tests/support/member_setup.rs"]
mod fixture_setup;
