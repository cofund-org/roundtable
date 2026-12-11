//! Browser wallet state, signing custody, and chain synchronization.
pub(crate) use roundtable::platform as os;
mod roundtable_common;
pub use roundtable_common::*;
mod session;
pub use session::*;
pub mod browser_host;
mod db;
mod elapsed_budget;
mod electrum_diagnostics;
mod electrum_memory;
mod electrum_sync;
mod electrum_transport;
pub mod host_handles;
mod native_task;
mod network_runtime;
mod p2mr_payment;
mod p2mr_tracking;
mod wait;
mod wallet_store;
use crate::wallet::os::fs;
pub use elapsed_budget::BrowserElapsedBudget;
pub use network_runtime::{BrowserExecutionHandle, BrowserExecutionStatus};

use roundtable::clock::{SystemTime, UNIX_EPOCH};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bdk_wallet::bitcoin::blockdata::constants::genesis_block;
use bdk_wallet::bitcoin::consensus::{deserialize, serialize};

use crate::wallet::db::{params, Connection, OpenFlags, OptionalExtension};
use bdk_wallet::bitcoin::{Address, Amount, BlockHash, FeeRate, Network, Transaction, Txid};
use bdk_wallet::{KeychainKind, PersistedWallet, Wallet, WalletPersister};
use zeroize::Zeroizing;

const SCAN_COVERAGE_SCHEMA_VERSION: i64 = 3;

const MAX_TRANSACTION_BYTES: usize = 4 * 1024 * 1024;
const MAX_ELECTRUM_STOP_GAP: u32 = 10_000;

const MAX_FEE_RATE_SAT_PER_VB: u64 = 10_000;

/// Stable error categories crossing the `UniFFI` boundary.
#[derive(Debug, thiserror::Error)]
pub enum BrowserError {
    #[error("invalid browser wallet input: {details}")]
    InvalidInput { details: String },
    #[error("wallet database failure: {details}")]
    Database { details: String },
    #[error("RoundTable protocol failure: {details}")]
    Protocol { details: String },
    #[error("unsupported coordinated-account profile {profile} for {capability}")]
    UnsupportedProfile { profile: String, capability: String },
    #[error("wallet signing failure: {details}")]
    Signing { details: String },
    #[error("Electrum failure: {details}")]
    Electrum { details: String },
    #[error("wallet execution {status:?}: {details}")]
    Execution {
        status: BrowserExecutionStatus,
        details: String,
    },
    #[error("browser wallet internal failure: {details}")]
    Internal { details: String },
    /// A recognized legacy recovery envelope failed custody authentication
    /// before any native installation history was opened or written.
    #[error("recovery custody does not authenticate this archive: {details}")]
    RecoveryCustodyMismatch { details: String },
    /// The bytes are a RoundTable user file of the other kind.
    /// `found_table` is true when a table backup was opened as an invitation.
    #[error("RoundTable file kind does not match this action")]
    WrongRoundtableFile { found_table: bool },
}

/// Process-owned transport lifetime, separate from endpoint health.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserNetworkPhase {
    Stopped,
    Running,
    Stopping,
}
/// Root retirement is complete only when both independent managers are stopped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserNetworkRuntimeStatus {
    pub electrum_phase: BrowserNetworkPhase,
    pub electrum_generation: u64,
    pub relay_phase: BrowserNetworkPhase,
    pub relay_generation: u64,
}
/// Read lifecycle state without constructing either networking runtime.

pub fn browser_network_status() -> BrowserNetworkRuntimeStatus {
    let electrum = electrum_transport::process_status();
    let electrum_phase = match electrum.phase {
        electrum_transport::ProcessPhase::Stopped => BrowserNetworkPhase::Stopped,
        electrum_transport::ProcessPhase::Running => BrowserNetworkPhase::Running,
        electrum_transport::ProcessPhase::Stopping => BrowserNetworkPhase::Stopping,
    };

    let (relay_phase, relay_generation) = {
        use roundtable::socket::hub::{ProcessPhase, SharedRelayHub};
        let relay = SharedRelayHub::process_status();
        (
            match relay.phase {
                ProcessPhase::Stopped => BrowserNetworkPhase::Stopped,
                ProcessPhase::Running => BrowserNetworkPhase::Running,
                ProcessPhase::Stopping => BrowserNetworkPhase::Stopping,
            },
            relay.generation,
        )
    };

    BrowserNetworkRuntimeStatus {
        electrum_phase,
        electrum_generation: electrum.generation,
        relay_phase,
        relay_generation,
    }
}

/// Notify native transports of a network-route change or suspend/resume boundary.
/// This invalidates stale observations and connections; it grants no execution authority.

pub fn browser_network_changed() {
    electrum_transport::invalidate_network();
    // Not `existing_process`: that defers when the registry is busy, and a
    // dropped signal would leave an approval that is past its relay barrier
    // running across the change.

    roundtable::socket::hub::SharedRelayHub::invalidate_process_network();
}
impl BrowserError {
    fn invalid(details: impl Into<String>) -> Self {
        Self::InvalidInput {
            details: details.into(),
        }
    }

    fn database(error: impl std::fmt::Display) -> Self {
        Self::Database {
            details: error.to_string(),
        }
    }

    fn protocol(error: impl std::fmt::Display) -> Self {
        Self::Protocol {
            details: error.to_string(),
        }
    }

    fn signing(error: impl std::fmt::Display) -> Self {
        Self::Signing {
            details: error.to_string(),
        }
    }

    fn electrum(error: impl std::fmt::Display) -> Self {
        Self::Electrum {
            details: error.to_string(),
        }
    }

    fn electrum_rpc(error: electrum_client::Error) -> Self {
        Self::Electrum {
            details: electrum_diagnostics::ElectrumFailure::capture(&error).encode(),
        }
    }

    fn internal(details: impl Into<String>) -> Self {
        Self::Internal {
            details: details.into(),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserNetwork {
    Regtest,
    Signet,
    Mutinynet,
    /// Shrincsnet's custom Signet, with P2MR and SHRINCS active: Post-quantum tables only.
    Shrincsnet,
}

impl BrowserNetwork {
    const fn bitcoin(self) -> Network {
        match self {
            Self::Regtest => Network::Regtest,
            Self::Signet | Self::Mutinynet | Self::Shrincsnet => Network::Signet,
        }
    }

    const fn roundtable(self) -> roundtable::Network {
        match self {
            Self::Regtest => roundtable::Network::Regtest,
            Self::Signet => roundtable::Network::Signet,
            Self::Mutinynet => roundtable::Network::Mutinynet,
            Self::Shrincsnet => roundtable::Network::Shrincsnet,
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Self::Regtest => "regtest",
            Self::Signet => "signet",
            Self::Mutinynet => "mutinynet",
            Self::Shrincsnet => "shrincsnet",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserPublicDescriptors {
    pub external_descriptor: String,
    pub external_checksum: String,
    pub internal_descriptor: String,
    pub internal_checksum: String,
}
/// One persisted external receive address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserAddress {
    pub network: BrowserNetwork,
    pub address: String,
    pub derivation_index: u32,
}

/// BDK balance categories, in satoshis.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserBalance {
    pub confirmed_sat: u64,
    pub trusted_pending_sat: u64,
    pub untrusted_pending_sat: u64,
    pub immature_sat: u64,
    pub trusted_spendable_sat: u64,
    pub total_sat: u64,
}

/// Electrum operation used to obtain one persisted wallet update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserSyncKind {
    FullScan,
    Sync,
}

/// Persisted BDK chain tip after an Electrum update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserChainTip {
    pub height: u32,
    pub block_hash: String,
}

/// Typed status returned after applying and persisting an Electrum update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserSyncResult {
    pub kind: BrowserSyncKind,
    pub tip: BrowserChainTip,
    pub balance: BrowserBalance,
    pub database_changed: bool,
    pub chain_update_received: bool,
    pub received_transactions: u32,
    pub received_txouts: u32,
    pub received_anchors: u32,
    pub received_mempool_entries: u32,
    pub received_evictions: u32,
    pub wallet_transactions: u32,
    pub wallet_unspent_outputs: u32,
    pub last_active_external_index: Option<u32>,
    pub last_active_internal_index: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BrowserRoundtableChainRefresh {
    Covered,
    /// A user sync checks both full descriptor ranges, including on a stable tip.
    FullScan,
    /// A recovery can be large and keeps its durable range cursor.
    ExplicitRecovery,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RoundtableScanCoverage {
    wallet_id: [u8; 32],
    stop_gap: u32,
    wallet_mutation_revision: i64,
    tip_height: u32,
    tip_hash: BlockHash,
    last_active_external_index: Option<u32>,
    last_active_internal_index: Option<u32>,
}

enum RoundtableScanCoverageRead {
    Absent,
    Valid(RoundtableScanCoverage),
    Inconsistent,
}

pub struct BrowserWallet {
    inner: Arc<Mutex<WalletRuntime>>,
    completion_active: Arc<std::sync::atomic::AtomicBool>,
    execution: network_runtime::ExecutionBinding,
}
impl BrowserWallet {
    /// Bind subsequent operations to an adopted, revocable host generation.
    pub fn set_execution(
        &self,
        execution: Arc<BrowserExecutionHandle>,
    ) -> Result<(), BrowserError> {
        self.execution.adopt(execution.token())
    }
    pub fn revoke_execution(&self) {
        self.execution.revoke();
    }

    /// Return the exact Bitcoin chain authenticated by enrollment and persisted with this wallet.
    ///
    /// # Errors
    ///
    /// Returns an error if the wallet lock is poisoned or the persisted network is unsupported.
    pub fn network(&self) -> Result<BrowserNetwork, BrowserError> {
        self.lock()?.network()
    }

    /// Return the public receive and change descriptors. Secret keys are never returned.
    ///
    /// # Errors
    ///
    /// Returns an internal error if another thread poisoned the wallet lock.
    pub fn public_descriptors(&self) -> Result<BrowserPublicDescriptors, BrowserError> {
        self.lock()?.public_descriptors()
    }

    /// Return the persisted BDK wallet balance.
    ///
    /// # Errors
    ///
    /// Returns a database error if committed state cannot be refreshed, or an internal error if
    /// another thread poisoned the wallet lock.
    pub fn balance(&self) -> Result<BrowserBalance, BrowserError> {
        let mut state = self.lock()?;
        state.refresh_committed()?;
        Ok(mobile_balance(&state.wallet))
    }
}

impl BrowserWallet {
    fn from_runtime(runtime: WalletRuntime) -> Arc<Self> {
        let execution = network_runtime::ExecutionBinding::default();
        Arc::new(Self {
            inner: Arc::new(Mutex::new(runtime)),
            completion_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            execution,
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, WalletRuntime>, BrowserError> {
        self.inner
            .lock()
            .map_err(|_| BrowserError::internal("wallet state lock is poisoned"))
    }
}
fn descriptor_checksum(descriptor: &str) -> String {
    descriptor
        .rsplit_once('#')
        .map(|(_, checksum)| checksum.to_owned())
        .unwrap_or_default()
}

struct WalletMaterial {
    network: BrowserNetwork,
    wallet_id: [u8; 32],
    external: String,
    internal: String,
    signer: Option<Zeroizing<[u8; 78]>>,
}
fn open_or_create_watch_descriptors(
    path: &str,
    network: BrowserNetwork,
    wallet_id: [u8; 32],
    external: &str,
    internal: &str,
) -> Result<Arc<BrowserWallet>, BrowserError> {
    open_or_create_wallet_from_material(
        path,
        &WalletMaterial {
            network,
            wallet_id,
            external: external.to_owned(),
            internal: internal.to_owned(),
            signer: None,
        },
    )
}
fn open_or_create_wallet_from_material(
    database_path: &str,
    material: &WalletMaterial,
) -> Result<Arc<BrowserWallet>, BrowserError> {
    let network = material.network;
    let wallet_id = material.wallet_id;
    let external = material.external.as_str();
    let internal = material.internal.as_str();
    let path = validate_database_path(database_path, DatabaseMode::Create)?;
    let mut connection = open_connection(&path, DatabaseMode::Create)?;
    match classify_database(&connection)? {
        WalletDatabaseState::Creatable => {
            restrict_database_permissions(&path)?;
            {
                let transaction = connection.transaction().map_err(BrowserError::database)?;
                transaction
                    .execute_batch(
                        "CREATE TABLE roundtable_wallet (
                            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                            mutation_revision INTEGER NOT NULL CHECK (mutation_revision >= 0)
                        ) STRICT;
                        CREATE TABLE roundtable_wallet_identity (
                            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                            network TEXT NOT NULL,
                            wallet_id BLOB NOT NULL CHECK (length(wallet_id) = 32),
                            external_descriptor TEXT NOT NULL,
                            internal_descriptor TEXT NOT NULL
                        ) STRICT;
                        INSERT INTO roundtable_wallet(singleton, mutation_revision)
                        VALUES (1, 0);",
                    )
                    .map_err(BrowserError::database)?;
                transaction
                    .execute(
                        "INSERT INTO roundtable_wallet_identity(
                            singleton, network, wallet_id, external_descriptor, internal_descriptor
                        ) VALUES (1, ?1, ?2, ?3, ?4)",
                        params![network.label(), wallet_id.as_slice(), external, internal],
                    )
                    .map_err(BrowserError::database)?;
                let created = Wallet::create(external.to_owned(), internal.to_owned())
                    .network(network.bitcoin())
                    .genesis_hash(genesis_block(network.bitcoin()).block_hash())
                    .create_wallet(&mut db::InTransaction(&transaction))
                    .map_err(map_mobile_create_error)?;
                drop(created);

                create_scan_coverage_table(&transaction)?;
                transaction.commit().map_err(BrowserError::database)?;
            }
        }
        WalletDatabaseState::InitializedOrForeign => {}
    }
    let stored: (String, Vec<u8>, String, String) = connection
        .query_row(
            "SELECT network, wallet_id, external_descriptor, internal_descriptor
             FROM roundtable_wallet_identity WHERE singleton = 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .map_err(BrowserError::database)?;
    if stored.0 != network.label()
        || stored.1.as_slice() != wallet_id
        || stored.2 != external
        || stored.3 != internal
    {
        return Err(BrowserError::invalid(
            "watch wallet identity does not match the formed policy",
        ));
    }
    let watch = WatchIdentity {
        signer: material.signer.clone(),
        network,
        wallet_id,
        external: external.to_owned(),
        internal: internal.to_owned(),
    };
    let revision_before = read_mutation_revision(&connection)?;
    let wallet = watch
        .load_wallet(&mut connection, BrowserError::database)?
        .ok_or_else(|| BrowserError::invalid("SQLite database contains no BDK wallet state"))?;
    let revision_after = read_mutation_revision(&connection)?;
    if revision_before != revision_after {
        return Err(BrowserError::database(
            "wallet changed while loading; retry opening the wallet",
        ));
    }
    wallet_store::initialize(&mut connection)?;
    Ok(BrowserWallet::from_runtime(WalletRuntime {
        store_operation: None,

        unresolved_operation: None,
        store_identity: Arc::new(()),
        store_uncertain: false,
        connection,
        wallet,
        watch,
    }))
}
struct WatchIdentity {
    signer: Option<Zeroizing<[u8; 78]>>,
    network: BrowserNetwork,
    wallet_id: [u8; 32],
    external: String,
    internal: String,
}

impl WatchIdentity {
    fn load_wallet(
        &self,
        connection: &mut Connection,
        persistence: fn(crate::wallet::db::Error) -> BrowserError,
    ) -> Result<Option<PersistedWallet<Connection>>, BrowserError> {
        let mut wallet = Wallet::load()
            .descriptor(KeychainKind::External, Some(self.external.clone()))
            .descriptor(KeychainKind::Internal, Some(self.internal.clone()))
            .check_network(self.network.bitcoin())
            .check_genesis_hash(genesis_block(self.network.bitcoin()).block_hash())
            .load_wallet(connection)
            .map_err(|error| match error {
                bdk_wallet::LoadWithPersistError::Persist(error) => persistence(error),
                other => BrowserError::invalid(format!("stored watch wallet is invalid: {other}")),
            })?;
        if let Some(wallet) = &mut wallet {
            // BDK's descriptor ID compares scripts, not complete key origins.
            // Match parsed public descriptors on both cold-open and candidate
            // reload, including origin/path details that leave scripts unchanged.
            for (keychain, expected) in [
                (KeychainKind::External, &self.external),
                (KeychainKind::Internal, &self.internal),
            ] {
                let expected: bdk_wallet::descriptor::ExtendedDescriptor = expected
                    .parse()
                    .map_err(|_| BrowserError::invalid("watch wallet descriptor is invalid"))?;
                if wallet.public_descriptor(keychain) != &expected {
                    return Err(BrowserError::invalid(
                        "stored watch wallet descriptor does not match the formed policy",
                    ));
                }
            }
            if let Some(signer) = &self.signer {
                attach_script_signer(wallet, signer)?;
            }
        }
        Ok(wallet)
    }
}

struct WalletRuntime {
    store_operation: Option<Arc<wallet_store::Operation>>,

    unresolved_operation: Option<Arc<wallet_store::Operation>>,
    store_identity: Arc<()>,
    store_uncertain: bool,
    connection: Connection,
    wallet: PersistedWallet<Connection>,
    watch: WatchIdentity,
}
impl WalletRuntime {
    fn public_descriptors(&self) -> Result<BrowserPublicDescriptors, BrowserError> {
        Ok(BrowserPublicDescriptors {
            external_descriptor: self.watch.external.clone(),
            internal_descriptor: self.watch.internal.clone(),
            external_checksum: descriptor_checksum(&self.watch.external),
            internal_checksum: descriptor_checksum(&self.watch.internal),
        })
    }
    fn committed_wallet_id(&self) -> Result<[u8; 32], BrowserError> {
        Ok(self.watch.wallet_id)
    }
    fn network(&self) -> Result<BrowserNetwork, BrowserError> {
        Ok(self.watch.network)
    }

    fn roundtable_scan_coverage_is_current(
        &mut self,
        required_stop_gap: u32,
    ) -> Result<bool, BrowserError> {
        self.refresh_committed()?;
        let RoundtableScanCoverageRead::Valid(coverage) = read_scan_coverage(&self.connection)?
        else {
            return Ok(false);
        };
        let current_revision = read_mutation_revision(&self.connection)?;
        if coverage.wallet_id != self.committed_wallet_id()?
            || coverage.stop_gap < required_stop_gap
            || coverage.wallet_mutation_revision > current_revision
            || coverage.last_active_external_index.is_some_and(|covered| {
                self.wallet
                    .derivation_index(KeychainKind::External)
                    .is_none_or(|revealed| revealed < covered)
            })
            || coverage.last_active_internal_index.is_some_and(|covered| {
                self.wallet
                    .derivation_index(KeychainKind::Internal)
                    .is_none_or(|revealed| revealed < covered)
            })
        {
            return Ok(false);
        }
        let tip = self.wallet.latest_checkpoint().block_id();
        // Advancing one block makes descriptor discovery coverage stale even
        // when the revealed-script sync was otherwise healthy: another member
        // may have used an unrevealed shared-wallet address in that block. A
        // concrete unknown mempool input is the independent intra-block
        // recovery trigger in the Motion layer.
        Ok(tip.height == coverage.tip_height && tip.hash == coverage.tip_hash)
    }
}
struct WalletMutationCandidate {
    store_identity: Arc<()>,
    // Follows an asynchronous scan candidate through its durable completion.
    // Ordinary local mutations keep their existing bounded caller ownership.
    _memory: Option<electrum_memory::MemoryGuard>,
    wallet: PersistedWallet<Connection>,
    observation_clock: Option<u64>,
    pending_clock: Option<u64>,
    wall_observations: std::collections::BTreeMap<Txid, u64>,
    expected_revision: i64,
}

impl Deref for WalletMutationCandidate {
    type Target = PersistedWallet<Connection>;

    fn deref(&self) -> &Self::Target {
        &self.wallet
    }
}

impl DerefMut for WalletMutationCandidate {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.wallet
    }
}

impl WalletRuntime {
    pub(crate) fn refresh_committed(&mut self) -> Result<(), BrowserError> {
        wallet_store::ensure_resolved(self)?;
        let candidate = self.mutation_candidate()?;
        self.wallet = candidate.wallet;
        Ok(())
    }

    /// Load an exact committed-state copy for one prospective mutation.
    ///
    /// The live wallet is never mutated until the candidate has persisted successfully. This
    /// gives every mobile write method operation-level rollback semantics even though BDK retains
    /// staged changes after its persister reports an error.
    fn mutation_candidate(&mut self) -> Result<WalletMutationCandidate, BrowserError> {
        wallet_store::read_only(self, Self::read_candidate)
    }

    fn read_candidate(&mut self) -> Result<WalletMutationCandidate, BrowserError> {
        let revision_before = read_revision_with(&self.connection, wallet_store::read_error)?;
        let wallet = self
            .watch
            .load_wallet(&mut self.connection, wallet_store::read_error)?
            .ok_or_else(|| BrowserError::internal("persisted BDK wallet state disappeared"))?;
        let revision_after = read_revision_with(&self.connection, wallet_store::read_error)?;
        if revision_before != revision_after {
            return Err(BrowserError::database(
                "wallet changed while loading a mutation candidate; retry the operation",
            ));
        }
        Ok(WalletMutationCandidate {
            wall_observations: Default::default(),
            pending_clock: None,
            observation_clock: db::clock(&self.connection).map_err(BrowserError::database)?,
            store_identity: self.store_identity.clone(),
            _memory: None,
            wallet,
            expected_revision: revision_before,
        })
    }

    fn commit_candidate(
        &mut self,
        candidate: WalletMutationCandidate,
    ) -> Result<bool, BrowserError> {
        wallet_store::persist(self, candidate, electrum_sync::CommitMetadata::default())?
            .promote(self)
    }
}
enum WalletDatabaseState {
    Creatable,
    InitializedOrForeign,
}

fn classify_database(
    connection: &rusqlite::Connection,
) -> Result<WalletDatabaseState, BrowserError> {
    let schema_count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            [],
            |row| row.get(0),
        )
        .map_err(BrowserError::database)?;
    if schema_count != 0 {
        return Ok(WalletDatabaseState::InitializedOrForeign);
    }

    let application_id: i64 = connection
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(BrowserError::database)?;
    let user_version: i64 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(BrowserError::database)?;
    if application_id == 0 && user_version == 0 {
        Ok(WalletDatabaseState::Creatable)
    } else {
        Err(BrowserError::invalid(
            "schema-empty SQLite database has a foreign application ID or user version",
        ))
    }
}

fn map_mobile_create_error(
    error: bdk_wallet::CreateWithPersistError<crate::wallet::db::Error>,
) -> BrowserError {
    match error {
        bdk_wallet::CreateWithPersistError::Persist(error) => BrowserError::database(error),
        bdk_wallet::CreateWithPersistError::Descriptor(error) => {
            BrowserError::internal(format!("validated multisig descriptor failed: {error}"))
        }
        bdk_wallet::CreateWithPersistError::DataAlreadyExists(_) => {
            BrowserError::invalid("create requires an empty dedicated SQLite wallet store")
        }
    }
}

fn scan_coverage_schema(if_not_exists: bool) -> String {
    // Version1 certified gap discovery only; version2 could preserve activity
    // from an obsolete tip. Keep those optional tables/constraints untouched.
    // An absent v3 hint requires one fresh recovery, preserving wallet facts.
    let qualifier = if if_not_exists { "IF NOT EXISTS " } else { "" };
    format!(
        "CREATE TABLE {qualifier}roundtable_scan_coverage_v3 (
            singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
            schema_version INTEGER NOT NULL CHECK (schema_version = {SCAN_COVERAGE_SCHEMA_VERSION}),
            wallet_id BLOB NOT NULL CHECK (length(wallet_id) = 32),
            stop_gap INTEGER NOT NULL CHECK (stop_gap BETWEEN 1 AND {MAX_ELECTRUM_STOP_GAP}),
            wallet_mutation_revision INTEGER NOT NULL CHECK (wallet_mutation_revision >= 0),
            tip_height INTEGER NOT NULL CHECK (tip_height BETWEEN 0 AND 4294967295),
            tip_hash TEXT NOT NULL CHECK (length(CAST(tip_hash AS BLOB)) = 64),
            last_active_external_index INTEGER CHECK (
                last_active_external_index IS NULL
                OR last_active_external_index BETWEEN 0 AND 4294967295
            ),
            last_active_internal_index INTEGER CHECK (
                last_active_internal_index IS NULL
                OR last_active_internal_index BETWEEN 0 AND 4294967295
            )
        ) STRICT;"
    )
}

fn create_scan_coverage_table(
    transaction: &crate::wallet::db::Transaction<'_>,
) -> Result<(), BrowserError> {
    transaction
        .execute_batch(&scan_coverage_schema(false))
        .map_err(BrowserError::database)
}

fn ensure_scan_coverage_table(connection: &rusqlite::Connection) -> Result<(), BrowserError> {
    connection
        .execute_batch(&scan_coverage_schema(true))
        .map_err(BrowserError::database)
}

fn read_mutation_revision(connection: &rusqlite::Connection) -> Result<i64, BrowserError> {
    read_revision_with(connection, BrowserError::database)
}

fn read_revision_with(
    connection: &rusqlite::Connection,
    persistence: fn(crate::wallet::db::Error) -> BrowserError,
) -> Result<i64, BrowserError> {
    let revision = connection
        .query_row(
            "SELECT CASE
                        WHEN typeof(mutation_revision) = 'integer'
                         AND mutation_revision BETWEEN 0 AND 9223372036854775807
                        THEN mutation_revision
                        ELSE -1
                    END
             FROM roundtable_wallet
             WHERE typeof(singleton) = 'integer' AND singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(persistence)?;
    if revision < 0 {
        return Err(BrowserError::database(
            "invalid browser wallet wallet mutation revision",
        ));
    }
    Ok(revision)
}

#[allow(clippy::too_many_lines)]
fn read_scan_coverage(
    connection: &rusqlite::Connection,
) -> Result<RoundtableScanCoverageRead, BrowserError> {
    let row = connection
        .query_row(
            "SELECT
                CASE
                    WHEN typeof(schema_version) = 'integer' AND schema_version = ?1
                    THEN schema_version ELSE 0
                END,
                CASE
                    WHEN typeof(wallet_id) = 'blob' AND length(wallet_id) = 32
                    THEN wallet_id ELSE X''
                END,
                CASE
                    WHEN typeof(stop_gap) = 'integer' AND stop_gap BETWEEN 1 AND ?2
                    THEN stop_gap ELSE 0
                END,
                CASE
                    WHEN typeof(wallet_mutation_revision) = 'integer'
                     AND wallet_mutation_revision BETWEEN 0 AND 9223372036854775807
                    THEN wallet_mutation_revision ELSE -1
                END,
                CASE
                    WHEN typeof(tip_height) = 'integer' AND tip_height BETWEEN 0 AND 4294967295
                    THEN tip_height ELSE -1
                END,
                CASE
                    WHEN typeof(tip_hash) = 'text'
                     AND length(CAST(tip_hash AS BLOB)) = 64
                    THEN tip_hash ELSE ''
                END,
                CASE
                    WHEN last_active_external_index IS NULL THEN -1
                    WHEN typeof(last_active_external_index) = 'integer'
                     AND last_active_external_index BETWEEN 0 AND 4294967295
                    THEN last_active_external_index ELSE -2
                END,
                CASE
                    WHEN last_active_internal_index IS NULL THEN -1
                    WHEN typeof(last_active_internal_index) = 'integer'
                     AND last_active_internal_index BETWEEN 0 AND 4294967295
                    THEN last_active_internal_index ELSE -2
                END
             FROM roundtable_scan_coverage_v3
             WHERE typeof(singleton) = 'integer' AND singleton = 1",
            params![SCAN_COVERAGE_SCHEMA_VERSION, MAX_ELECTRUM_STOP_GAP],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            },
        )
        .optional()
        .map_err(BrowserError::database)?;
    let Some((
        schema_version,
        wallet_id,
        stop_gap,
        wallet_mutation_revision,
        tip_height,
        tip_hash,
        last_active_external_index,
        last_active_internal_index,
    )) = row
    else {
        return Ok(RoundtableScanCoverageRead::Absent);
    };
    let parsed = (|| {
        if schema_version != SCAN_COVERAGE_SCHEMA_VERSION
            || wallet_id.len() != 32
            || stop_gap <= 0
            || wallet_mutation_revision < 0
            || tip_height < 0
            || tip_hash.is_empty()
            || last_active_external_index < -1
            || last_active_internal_index < -1
        {
            return None;
        }
        Some(RoundtableScanCoverage {
            wallet_id: wallet_id.try_into().ok()?,
            stop_gap: u32::try_from(stop_gap).ok()?,
            wallet_mutation_revision,
            tip_height: u32::try_from(tip_height).ok()?,
            tip_hash: BlockHash::from_str(&tip_hash).ok()?,
            last_active_external_index: (last_active_external_index >= 0)
                .then(|| u32::try_from(last_active_external_index).ok())
                .flatten(),
            last_active_internal_index: (last_active_internal_index >= 0)
                .then(|| u32::try_from(last_active_internal_index).ok())
                .flatten(),
        })
    })();
    Ok(match parsed {
        Some(coverage) => RoundtableScanCoverageRead::Valid(coverage),
        None => RoundtableScanCoverageRead::Inconsistent,
    })
}

fn write_scan_coverage_transaction(
    transaction: &crate::wallet::db::Transaction<'_>,
    coverage: &RoundtableScanCoverage,
) -> Result<(), BrowserError> {
    transaction
        .execute(
            "INSERT INTO roundtable_scan_coverage_v3 (
                singleton, schema_version, wallet_id, stop_gap,
                wallet_mutation_revision, tip_height, tip_hash,
                last_active_external_index, last_active_internal_index
             ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(singleton) DO UPDATE SET
                schema_version = excluded.schema_version,
                wallet_id = excluded.wallet_id,
                stop_gap = excluded.stop_gap,
                wallet_mutation_revision = excluded.wallet_mutation_revision,
                tip_height = excluded.tip_height,
                tip_hash = excluded.tip_hash,
                last_active_external_index = excluded.last_active_external_index,
                last_active_internal_index = excluded.last_active_internal_index",
            params![
                SCAN_COVERAGE_SCHEMA_VERSION,
                coverage.wallet_id,
                coverage.stop_gap,
                coverage.wallet_mutation_revision,
                coverage.tip_height,
                coverage.tip_hash.to_string(),
                coverage.last_active_external_index,
                coverage.last_active_internal_index,
            ],
        )
        .map_err(BrowserError::database)?;
    Ok(())
}

#[derive(Clone, Copy)]
struct ElectrumUpdateSummary {
    chain_update_received: bool,
    received_transactions: u32,
    received_txouts: u32,
    received_anchors: u32,
    received_mempool_entries: u32,
    received_evictions: u32,
    last_active_external_index: Option<u32>,
    last_active_internal_index: Option<u32>,
}

impl ElectrumUpdateSummary {
    fn new<A>(
        update: &bdk_wallet::chain::TxUpdate<A>,
        chain_update_received: bool,
        last_active_external_index: Option<u32>,
        last_active_internal_index: Option<u32>,
    ) -> Result<Self, BrowserError> {
        Ok(Self {
            chain_update_received,
            received_transactions: bounded_count(update.txs.len(), "Electrum transactions")?,
            received_txouts: bounded_count(update.txouts.len(), "Electrum transaction outputs")?,
            received_anchors: bounded_count(update.anchors.len(), "Electrum anchors")?,
            received_mempool_entries: bounded_count(
                update.seen_ats.len(),
                "Electrum mempool entries",
            )?,
            received_evictions: bounded_count(update.evicted_ats.len(), "Electrum evictions")?,
            last_active_external_index,
            last_active_internal_index,
        })
    }
}

fn electrum_sync_result(
    state: &WalletRuntime,
    kind: BrowserSyncKind,
    summary: ElectrumUpdateSummary,
    database_changed: bool,
) -> Result<BrowserSyncResult, BrowserError> {
    let wallet = &state.wallet;
    let block_id = wallet.latest_checkpoint().block_id();
    Ok(BrowserSyncResult {
        kind,
        tip: BrowserChainTip {
            height: block_id.height,
            block_hash: block_id.hash.to_string(),
        },
        balance: mobile_balance(wallet),
        database_changed,
        chain_update_received: summary.chain_update_received,
        received_transactions: summary.received_transactions,
        received_txouts: summary.received_txouts,
        received_anchors: summary.received_anchors,
        received_mempool_entries: summary.received_mempool_entries,
        received_evictions: summary.received_evictions,
        wallet_transactions: bounded_count(wallet.transactions().count(), "wallet transactions")?,
        wallet_unspent_outputs: bounded_count(wallet.list_unspent().count(), "wallet outputs")?,
        last_active_external_index: summary.last_active_external_index,
        last_active_internal_index: summary.last_active_internal_index,
    })
}

fn mobile_balance(wallet: &Wallet) -> BrowserBalance {
    let balance = wallet.balance();
    BrowserBalance {
        confirmed_sat: balance.confirmed.to_sat(),
        trusted_pending_sat: balance.trusted_pending.to_sat(),
        untrusted_pending_sat: balance.untrusted_pending.to_sat(),
        immature_sat: balance.immature.to_sat(),
        trusted_spendable_sat: balance.trusted_spendable().to_sat(),
        total_sat: balance.total().to_sat(),
    }
}

// Bitcoin Core v31.0's default Signet assume-valid block (not a moving remote oracle):
// https://github.com/bitcoin/bitcoin/blob/v31.0/src/kernel/chainparams.cpp
// Custom Signets share the genesis block, so genesis alone cannot identify public Signet.
const PUBLIC_SIGNET_CHECKPOINT_HEIGHT: u32 = 293_175;
const PUBLIC_SIGNET_CHECKPOINT_HASH: &str =
    "00000008414aab61092ef93f1aacc54cf9e9f16af29ddad493b908a01ff5c329";
// Historical block served by Mutinynet's TLS Electrum service, pinned on 2026-09-10.
// Like the public Signet pin, this detects configuration mistakes, not dishonest servers.
const MUTINYNET_CHECKPOINT_HEIGHT: u32 = 293_175;
const MUTINYNET_CHECKPOINT_HASH: &str =
    "00000189b8ff4dd7663675f47e31697cf198dd89f881773d74329f30c250baa1";
// Historical block served by Shrincsnet's Electrum service (mempool-electrs), pinned on
// 2026-12-11 from `blockchain.block.header` and the explorer's REST API, which agree.
// Shrincsnet shares Signet's genesis, so this pin is what tells the two chains apart; a rule
// change that resets the chain also changes it.
const SHRINCSNET_CHECKPOINT: Option<(u32, &str)> = Some((
    1_500,
    "0000026d8bbfa98fbffb51e150645fe6769f08358b01bca72bec8a65e6168cad",
));

// Admission before wallet queries, updates, broadcasts, or caching. This detects chain
// misconfiguration; it is not independent consensus validation of an untrusted server.
fn validate_electrum_chain(
    network: BrowserNetwork,
    mut header_hash: impl FnMut(u32) -> Result<BlockHash, BrowserError>,
) -> Result<(), BrowserError> {
    validate_electrum_genesis(network, header_hash(0)?)?;
    let checkpoint = match network {
        BrowserNetwork::Regtest => None,
        BrowserNetwork::Signet => Some((
            PUBLIC_SIGNET_CHECKPOINT_HEIGHT,
            PUBLIC_SIGNET_CHECKPOINT_HASH,
            "public Signet",
        )),
        BrowserNetwork::Mutinynet => Some((
            MUTINYNET_CHECKPOINT_HEIGHT,
            MUTINYNET_CHECKPOINT_HASH,
            "Mutinynet",
        )),
        BrowserNetwork::Shrincsnet => {
            let (height, hash) = SHRINCSNET_CHECKPOINT.ok_or_else(|| {
                BrowserError::electrum("Shrincsnet has no pinned block yet; use regtest")
            })?;
            Some((height, hash, "Shrincsnet"))
        }
    };
    if let Some((height, expected, label)) = checkpoint {
        let observed = header_hash(height).map_err(|error| {
            BrowserError::electrum(format!(
                "Electrum server cannot verify {label} checkpoint at height {height}: {error}"
            ))
        })?;
        if observed.to_string() != expected {
            return Err(BrowserError::electrum(format!(
                "Electrum server block {observed} at height {height} does not match {label} checkpoint {expected}"
            )));
        }
    }
    Ok(())
}

fn validate_electrum_genesis(
    network: BrowserNetwork,
    observed_genesis: BlockHash,
) -> Result<(), BrowserError> {
    let expected_genesis =
        bdk_wallet::bitcoin::blockdata::constants::genesis_block(network.bitcoin()).block_hash();
    if observed_genesis != expected_genesis {
        return Err(BrowserError::electrum(format!(
            "Electrum server genesis {observed_genesis} does not match {} genesis {expected_genesis}",
            network.label(),
        )));
    }
    Ok(())
}

fn native_electrum_endpoint(
    endpoint: &str,
) -> Result<roundtable_core::transport::endpoint::ElectrumEndpoint<'_>, BrowserError> {
    roundtable_core::transport::endpoint::ElectrumEndpoint::parse(endpoint)
        .map_err(|error| BrowserError::invalid(error.message()))
}

fn validate_electrum_endpoint(endpoint: &str) -> Result<(), BrowserError> {
    native_electrum_endpoint(endpoint).map(|_| ())
}

fn bounded_usize(value: u32, maximum: u32, field: &str) -> Result<usize, BrowserError> {
    if value == 0 || value > maximum {
        return Err(BrowserError::invalid(format!(
            "{field} must be between 1 and {maximum}"
        )));
    }
    usize::try_from(value).map_err(|_| BrowserError::internal(format!("{field} does not fit")))
}

fn bounded_count(value: usize, field: &str) -> Result<u32, BrowserError> {
    u32::try_from(value).map_err(|_| BrowserError::internal(format!("{field} count exceeds u32")))
}

enum RecipientError {
    Encoding,
    Network,
    Amount,
    Dust,
}

fn payment_recipient(
    recipient: &str,
    amount_sat: u64,
    network: BrowserNetwork,
) -> Result<Address, RecipientError> {
    if recipient.is_empty() || recipient.len() > 128 {
        return Err(RecipientError::Encoding);
    }
    let address = Address::from_str(recipient)
        .map_err(|_| RecipientError::Encoding)?
        .require_network(network.bitcoin())
        .map_err(|_| RecipientError::Network)?;
    if amount_sat == 0 || amount_sat > Amount::MAX_MONEY.to_sat() {
        return Err(RecipientError::Amount);
    }
    if amount_sat < address.script_pubkey().minimal_non_dust().to_sat() {
        return Err(RecipientError::Dust);
    }
    Ok(address)
}

#[derive(Clone, Copy)]
enum DatabaseMode {
    Create,
    Load,
}

fn validate_database_path(
    database_path: &str,
    mode: DatabaseMode,
) -> Result<PathBuf, BrowserError> {
    if database_path.is_empty() || database_path == ":memory:" {
        return Err(BrowserError::invalid(
            "database path must name an application-private SQLite file",
        ));
    }
    let path = PathBuf::from(database_path);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(BrowserError::invalid(
                "database path must not be a symbolic link",
            ));
        }
        Ok(metadata) if !metadata.is_file() => {
            return Err(BrowserError::invalid(
                "database path exists but is not a regular file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if matches!(mode, DatabaseMode::Load) {
                return Err(BrowserError::invalid("wallet database does not exist"));
            }
        }
        Err(error) => return Err(BrowserError::database(error)),
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::metadata(parent) {
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(BrowserError::invalid(
                "wallet database parent path is not a directory",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(BrowserError::invalid(
                "wallet database parent directory does not exist",
            ));
        }
        Err(error) => return Err(BrowserError::database(error)),
    }
    let canonical_parent = fs::canonicalize(parent).map_err(BrowserError::database)?;
    let file_name = path.file_name().ok_or_else(|| {
        BrowserError::invalid("database path must name an application-private SQLite file")
    })?;
    Ok(canonical_parent.join(file_name))
}

fn open_connection(path: &Path, mode: DatabaseMode) -> Result<Connection, BrowserError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_FULL_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW
        | if matches!(mode, DatabaseMode::Create) {
            OpenFlags::SQLITE_OPEN_CREATE
        } else {
            OpenFlags::empty()
        };
    let connection = Connection::open_with_flags(path, flags).map_err(BrowserError::database)?;
    configure_connection(&connection)?;
    Ok(connection)
}

fn configure_connection(connection: &rusqlite::Connection) -> Result<(), BrowserError> {
    connection
        .busy_timeout(Duration::from_secs(5))
        .map_err(BrowserError::database)?;
    connection
        .pragma_update(None, "foreign_keys", true)
        .map_err(BrowserError::database)?;
    connection
        .pragma_update(None, "secure_delete", true)
        .map_err(BrowserError::database)?;
    Ok(())
}

fn restrict_database_permissions(_path: &Path) -> Result<(), BrowserError> {
    Ok(())
}

mod signers;
use signers::p2wsh::attach_script_signer;

fn validate_fee_rate(fee_rate_sat_per_vb: u64) -> Result<FeeRate, BrowserError> {
    if fee_rate_sat_per_vb == 0 || fee_rate_sat_per_vb > MAX_FEE_RATE_SAT_PER_VB {
        return Err(BrowserError::invalid(format!(
            "fee rate must be between 1 and {MAX_FEE_RATE_SAT_PER_VB} sat/vB"
        )));
    }
    FeeRate::from_sat_per_vb(fee_rate_sat_per_vb)
        .ok_or_else(|| BrowserError::invalid("fee rate cannot be represented"))
}
