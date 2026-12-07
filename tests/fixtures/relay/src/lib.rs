//! Start the pinned relay so a test can be run against a real one.
//!
//! Relay-backed tests are the point. A mock relay agrees with whatever the code
//! under test believes, which is exactly the failure mode the Roundtable
//! transport keeps hitting: a withheld wrap looks like a wrap that was never
//! sent, a truncated page arrives with a perfectly genuine end-of-stored-events,
//! and a pre-authentication request answers with a silent empty page that reads
//! as an empty table. None of those are visible against a mock.
//!
//! This crate depends on nothing. It is deliberately not built on
//! `bitcoin-mdk-roundtable-nostr`, the service the courier replaces, so that a
//! courier test does not pull in 260,000 lines of the thing being deleted.
//!
//! # Availability
//!
//! The relay binary is not built by this repository's `cargo build`. A test that
//! needs one asks for it and skips cleanly when it is absent, so a checkout
//! without the pinned binary still runs the rest of the suite:
//!
//! ```no_run
//! # use roundtable_relay_fixture::{PinnedRelay, RelayBinary};
//! let Some(binary) = RelayBinary::discover() else {
//!     eprintln!("pinned relay not built; skipping");
//!     return;
//! };
//! let relay = PinnedRelay::start(&binary).expect("relay starts");
//! let url = relay.websocket_url();
//! ```

use std::fs;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// The relay configuration a Roundtable table requires of its relays.
///
/// Kept here rather than read from `interop/` so this crate resolves nothing
/// through a relative path: a test's working directory is its own crate, and a
/// fixture found by climbing `../..` breaks the moment a caller moves.
const FIXTURE: &str = include_str!("fixture.toml");

/// Environment variable that overrides the binary location.
const BINARY_ENV: &str = "ROUNDTABLE_RELAY";

/// A located relay binary.
#[derive(Clone, Debug)]
pub struct RelayBinary(PathBuf);

impl RelayBinary {
    /// Find the pinned binary, or report that there is none to run.
    ///
    /// Returns `None` rather than failing, because "the relay is not built
    /// here" is a normal state for a checkout and must not read as a test
    /// failure. A caller skips; it does not panic.
    #[must_use]
    pub fn discover() -> Option<Self> {
        if let Some(override_path) = std::env::var_os(BINARY_ENV) {
            let path = PathBuf::from(override_path);
            return path.is_file().then_some(Self(path));
        }
        std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join("nostr-rs-relay")).find(|p| p.is_file()).map(Self)
    }

    /// Use a binary the caller located itself.
    #[must_use]
    pub fn at(path: impl Into<PathBuf>) -> Option<Self> {
        let path = path.into();
        path.is_file().then_some(Self(path))
    }

    /// The path this binary was found at.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.0
    }
}

/// How much traffic a relay is built to carry.
///
/// The shipped fixture is tuned for one client asking a few questions. Three
/// members in one process is six live subscriptions and three publish paths
/// against a sixteen-deep broadcast buffer and a two-connection database pool,
/// and the relay drops a lagging subscriber silently — so a ceremony run at the
/// stock settings fails as a missing message, which reads as a courier bug and
/// is not one.
///
/// Raising these is a change to the *test rig*, not to the product, and any
/// gate measured against a raised rig has to say so.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capacity {
    /// Database connections the relay may open.
    pub max_conn: u32,
    /// Events buffered toward each live subscriber before it is dropped.
    pub broadcast_buffer: u32,
    /// Events buffered on the way to storage.
    pub event_persist_buffer: u32,
}

impl Capacity {
    /// The fixture as shipped: one client, a few questions.
    #[must_use]
    pub const fn shipped() -> Self {
        Self {
            max_conn: 2,
            broadcast_buffer: 16,
            event_persist_buffer: 16,
        }
    }

    /// Enough for a table of members to hold a ceremony in one process.
    ///
    /// Sized for the worst case the phase allows — twenty members, each with a
    /// standing subscription and a backfill window — rather than for three,
    /// because a rig that only just fits is a rig that produces flaky failures
    /// at the boundary.
    #[must_use]
    pub const fn table_ceremony() -> Self {
        Self {
            max_conn: 16,
            broadcast_buffer: 1_024,
            event_persist_buffer: 1_024,
        }
    }
}

impl Default for Capacity {
    fn default() -> Self {
        Self::shipped()
    }
}

/// How the relay under test is configured.
///
/// The two shapes exist because Roundtable's addressing requires a relay that
/// refuses deletions, and proving a qualification check works means running the
/// same binary both ways and watching the verdict flip.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Qualification {
    /// The fixture as shipped: no kind blacklist, so a keyholder can delete.
    #[default]
    Unqualified,
    /// `event_kind_blacklist = [5]`, which is what a table's relay must set.
    RefusesDeletion,
}

impl Qualification {
    fn extra_limits(self) -> &'static str {
        match self {
            Self::Unqualified => "",
            Self::RefusesDeletion => "event_kind_blacklist = [5]",
        }
    }
}

/// Why a relay could not be started.
#[derive(Debug)]
pub enum RelayStartError {
    /// A directory or the configuration file could not be written.
    Io(io::Error),
    /// No loopback port could be reserved.
    NoPort(io::Error),
    /// The binary could not be spawned.
    Spawn(io::Error),
    /// The process started but never accepted a connection.
    NeverListened { port: u16 },
}

impl std::fmt::Display for RelayStartError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "relay working directory: {error}"),
            Self::NoPort(error) => write!(formatter, "reserve a loopback port: {error}"),
            Self::Spawn(error) => write!(formatter, "spawn the relay: {error}"),
            Self::NeverListened { port } => {
                write!(formatter, "relay never listened on port {port}")
            }
        }
    }
}

impl std::error::Error for RelayStartError {}

/// A running relay on a private port with a private database.
///
/// Dropping it kills the process and removes the directory, so tests may run
/// concurrently and leave nothing behind.
#[derive(Debug)]
pub struct PinnedRelay {
    child: Option<Child>,
    port: u16,
    directory: PathBuf,
    binary: RelayBinary,
    qualification: Qualification,
    capacity: Capacity,
}

impl PinnedRelay {
    /// Start the relay with the fixture as shipped.
    ///
    /// # Errors
    ///
    /// If the working directory cannot be created, no port is free, the binary
    /// will not spawn, or it never accepts a connection.
    pub fn start(binary: &RelayBinary) -> Result<Self, RelayStartError> {
        Self::start_with(binary, Qualification::Unqualified)
    }

    /// Start the relay under a chosen qualification.
    ///
    /// # Errors
    ///
    /// As [`PinnedRelay::start`].
    pub fn start_with(
        binary: &RelayBinary,
        qualification: Qualification,
    ) -> Result<Self, RelayStartError> {
        Self::start_configured(binary, qualification, None, Capacity::shipped())
    }

    /// Start a relay sized to carry a whole table's ceremony.
    ///
    /// # Errors
    ///
    /// As [`PinnedRelay::start`].
    pub fn start_for_ceremony(
        binary: &RelayBinary,
        qualification: Qualification,
    ) -> Result<Self, RelayStartError> {
        Self::start_configured(binary, qualification, None, Capacity::table_ceremony())
    }

    /// The capacity this relay was started with, for a gate to record.
    #[must_use]
    pub fn capacity(&self) -> Capacity {
        self.capacity
    }

    /// Start a relay that pings an idle connection every `seconds`.
    ///
    /// The fixture ships with a five-minute keepalive, which is right for a
    /// relay and far too long for a test. A client that mishandles a keepalive
    /// tears its own connection down, and that fault is invisible until
    /// something idles across one, so the interval has to be reachable.
    ///
    /// # Errors
    ///
    /// As [`PinnedRelay::start`].
    pub fn start_pinging(binary: &RelayBinary, seconds: u32) -> Result<Self, RelayStartError> {
        Self::start_configured(
            binary,
            Qualification::Unqualified,
            Some(seconds),
            Capacity::shipped(),
        )
    }

    fn start_configured(
        binary: &RelayBinary,
        qualification: Qualification,
        ping_interval_seconds: Option<u32>,
        capacity: Capacity,
    ) -> Result<Self, RelayStartError> {
        let port = free_port().map_err(RelayStartError::NoPort)?;
        let directory = std::env::temp_dir().join(format!("roundtable-relay-{port}"));
        let data = directory.join("data");
        fs::create_dir_all(&data).map_err(RelayStartError::Io)?;

        let mut config = FIXTURE
            .replace("__PORT__", &port.to_string())
            .replace("__DATA_PATH__", &data.to_string_lossy());
        let extra = qualification.extra_limits();
        if !extra.is_empty() {
            config = config.replace("[limits]\n", &format!("[limits]\n{extra}\n"));
        }
        if let Some(seconds) = ping_interval_seconds {
            config = config.replace("ping_interval = 300", &format!("ping_interval = {seconds}"));
        }
        config = config
            .replace("max_conn = 2", &format!("max_conn = {}", capacity.max_conn))
            .replace(
                "broadcast_buffer = 16",
                &format!("broadcast_buffer = {}", capacity.broadcast_buffer),
            )
            .replace(
                "event_persist_buffer = 16",
                &format!("event_persist_buffer = {}", capacity.event_persist_buffer),
            );
        let config_path = directory.join("relay.toml");
        fs::write(&config_path, config).map_err(RelayStartError::Io)?;

        let child = Command::new(binary.path())
            .arg("--config")
            .arg(&config_path)
            .current_dir(&directory)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(RelayStartError::Spawn)?;

        let relay = Self {
            child: Some(child),
            port,
            directory,
            binary: binary.clone(),
            qualification,
            capacity,
        };
        relay.await_listening()?;
        Ok(relay)
    }

    /// Stop the relay, keeping everything it stored.
    ///
    /// Distinct from dropping it: a table's relay list is fixed at formation,
    /// so a test that needs a relay to go away and come back needs the same URL
    /// on the other side, which needs the same port and the same database.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// Start it again on the same port, with the same store.
    ///
    /// # Errors
    ///
    /// If the binary will not spawn or never accepts a connection. The port is
    /// the one this relay already held, so a race with another process that
    /// grabbed it in between presents here.
    pub fn restart(&mut self) -> Result<(), RelayStartError> {
        self.stop();
        let child = Command::new(self.binary.path())
            .arg("--config")
            .arg(self.directory.join("relay.toml"))
            .current_dir(&self.directory)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(RelayStartError::Spawn)?;
        self.child = Some(child);
        self.await_listening()
    }

    /// Throw away everything the relay has stored, while it is stopped.
    ///
    /// This is a relay operator running a retention policy, which is the case
    /// a courier has to survive: the wraps a table is relying on are simply
    /// gone, and nothing announces it.
    ///
    /// # Errors
    ///
    /// If the database files cannot be removed.
    ///
    /// # Panics
    ///
    /// If called while the relay is running, because a prune under a live
    /// relay would race its own writes and produce a result that means nothing.
    pub fn prune(&self) -> Result<(), io::Error> {
        assert!(
            self.child.is_none(),
            "prune the store only while the relay is stopped"
        );
        let data = self.directory.join("data");
        for entry in fs::read_dir(&data)? {
            let path = entry?.path();
            if path.is_file() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// How this relay was qualified, for a test to assert against.
    #[must_use]
    pub fn qualification(&self) -> Qualification {
        self.qualification
    }

    /// The loopback port this relay listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The URL to dial, with the trailing slash the fixture declares.
    ///
    /// NIP-42 binds an authentication event to the relay URL, and a relay
    /// compares that string rather than a parsed form, so a caller must present
    /// this exact spelling.
    #[must_use]
    pub fn websocket_url(&self) -> String {
        format!("ws://127.0.0.1:{}/", self.port)
    }

    /// The rendered configuration, for a test that asserts on it.
    ///
    /// # Errors
    ///
    /// If the file cannot be read back.
    pub fn rendered_config(&self) -> Result<String, io::Error> {
        fs::read_to_string(self.directory.join("relay.toml"))
    }

    fn await_listening(&self) -> Result<(), RelayStartError> {
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                // The listener answers before the database is open. Racing the
                // first query here produces a flake that looks like a relay
                // behaviour finding, which is the worst kind to chase.
                std::thread::sleep(Duration::from_millis(200));
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(RelayStartError::NeverListened { port: self.port })
    }
}

impl Drop for PinnedRelay {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Reserve a loopback port by binding and releasing it.
///
/// There is an unavoidable race between releasing and the relay binding. It is
/// narrow, and the alternative — letting the relay choose and parsing its
/// output — needs the log this fixture sends to `/dev/null`.
fn free_port() -> Result<u16, io::Error> {
    TcpListener::bind("127.0.0.1:0")?
        .local_addr()
        .map(|address| address.port())
}
