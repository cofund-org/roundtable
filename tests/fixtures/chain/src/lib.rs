//! A regtest chain, for tests that need one.
//!
//! Some questions cannot be answered without a chain. Whether a spend confirms
//! with the txid every member expects, what a device does when a competing
//! transaction spends its coins first, whether a reorg takes a confirmation
//! back and the latch holds anyway — none of those have a meaningful mock,
//! because the interesting behaviour is the chain's and not the wallet's.
//!
//! So this starts a real `bitcoind` in regtest and a real `electrs` against it,
//! on private ports and private directories, and tears both down afterwards.
//!
//! # Kept apart from the relay fixture
//!
//! A sibling crate rather than a module beside `bitcoin-mdk-relay-fixture`,
//! because most tests want one or the other. A relay test that had to build an
//! RPC client, and a chain test that had to build a WebSocket relay, would both
//! be paying for something they never start.
//!
//! # Availability
//!
//! Neither binary is built by this repository's `cargo build`. A test asks for
//! them and skips cleanly when they are absent, so a checkout without them
//! still runs the rest of the suite.

use std::fs;
use std::io;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod mining_rpc;

use std::sync::{atomic, Condvar, Mutex};

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client, RpcApi};

/// How many nodes may run at once in one process.
///
/// A node is not cheap: it spawns threads, opens files, and a miner brings a
/// hundred blocks with it. Six at once — which is what a default `cargo test`
/// does with six chain tests — exhausts the machine, and the symptom is
/// `connect` returning "resource temporarily unavailable" from somewhere with
/// nothing to do with the test.
///
/// Two rather than one, because proving that two nodes do not share a chain
/// needs two nodes alive at the same time.
///
/// Bounded here rather than left to whoever runs the suite. A fixture that only
/// works under `--test-threads=1` is one that fails in CI for reasons nobody
/// can see from the failure.
const CONCURRENT_NODES: usize = 2;

/// Permits, and somewhere to wait for one.
static NODE_PERMITS: (Mutex<usize>, Condvar) = (Mutex::new(CONCURRENT_NODES), Condvar::new());

/// Distinguishes one node's directory from every other node's in this process.
static NEXT_NODE: atomic::AtomicU64 = atomic::AtomicU64::new(0);

/// One node's right to exist, released when the node is dropped.
#[derive(Debug)]
struct Permit;

impl Permit {
    fn acquire() -> Self {
        let (available, waiting) = &NODE_PERMITS;
        let mut count = available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while *count == 0 {
            count = waiting
                .wait(count)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        *count -= 1;
        Self
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let (available, waiting) = &NODE_PERMITS;
        let mut count = available
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count += 1;
        waiting.notify_one();
    }
}

/// How long to wait for a service to answer before giving up.
const STARTUP_POLLS: usize = 200;
/// An index has to catch up with the chain before it listens, so it gets much
/// longer than a node that only has to answer.
const INDEX_STARTUP_POLLS: usize = 900;
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Consecutive agreeing height reads that count as "mining has stopped".
const QUIET_POLLS: usize = 5;

/// Core 31 took 73 seconds to generate 101 blocks on the qualification volume.
/// One fixed fixture deadline covers generation and settled-height recovery;
/// a lost response never renews it or permits a second in-flight generation.
const MINING_TIMEOUT: Duration = Duration::from_secs(180);

/// How many times one mining request may be re-sent before giving up.
const MINE_ATTEMPTS: usize = 3;

/// How long a failed mining call is given to turn out to have arrived anyway.
const GENERATE_GRACE: Duration = Duration::from_secs(2);

/// Where the pinned binaries land when this repository's tooling builds them.
/// Environment variables that override the binary locations.
pub const BITCOIND_ENV: &str = "ROUNDTABLE_BITCOIND";
pub const ELECTRS_ENV: &str = "ROUNDTABLE_ELECTRS";

/// A located pair of binaries.
#[derive(Clone, Debug)]
pub struct ChainBinaries {
    bitcoind: PathBuf,
    electrs: Option<PathBuf>,
    extra_args: Vec<String>,
}

impl ChainBinaries {
    /// Find the pinned binaries, or report that there are none to run.
    ///
    /// Returns `None` only when `bitcoind` is missing, because a chain without
    /// it is nothing. A missing `electrs` is reported separately, since plenty
    /// of tests need blocks and never need an address index.
    #[must_use]
    pub fn discover() -> Option<Self> {
        let bitcoind = located(BITCOIND_ENV, "bitcoind")?;
        Some(Self {
            electrs: located(ELECTRS_ENV, "electrs"),
            bitcoind,
            extra_args: Vec::new(),
        })
    }

    /// A node binary named directly, with no index, such as a fork's `bitcoind`
    /// for tests of its own rules.
    #[must_use]
    pub fn at(bitcoind: PathBuf) -> Self {
        Self {
            bitcoind,
            electrs: None,
            extra_args: Vec::new(),
        }
    }

    /// Extra arguments for every node started from these binaries, such as
    /// `-testactivationheight=p2mr@1`.
    #[must_use]
    pub fn with_args(mut self, args: &[&str]) -> Self {
        self.extra_args = args.iter().map(|a| (*a).to_owned()).collect();
        self
    }

    /// The node binary.
    #[must_use]
    pub fn bitcoind(&self) -> &Path {
        &self.bitcoind
    }

    /// The index binary, if this checkout has one.
    #[must_use]
    pub fn electrs(&self) -> Option<&Path> {
        self.electrs.as_deref()
    }
}

fn located(variable: &str, name: &str) -> Option<PathBuf> {
    if let Some(override_path) = std::env::var_os(variable) {
        let path = PathBuf::from(override_path);
        return path.is_file().then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
}

/// Why a service would not start.
#[derive(Debug)]
pub enum ChainError {
    /// A directory could not be made.
    Io(io::Error),
    /// No loopback port could be reserved.
    NoPort(io::Error),
    /// The binary could not be spawned.
    Spawn(io::Error),
    /// It started and then exited before answering.
    ///
    /// Carries what it said on the way out. A fixture that reports only that
    /// something died sends whoever reads the failure to go and reproduce it by
    /// hand, which is exactly the work the fixture exists to save.
    ExitedDuringStartup(String),
    /// It never answered.
    Timeout,
    /// The node refused a call.
    Rpc(String),
}

impl std::fmt::Display for ChainError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "chain working directory: {error}"),
            Self::NoPort(error) => write!(formatter, "reserve a loopback port: {error}"),
            Self::Spawn(error) => write!(formatter, "spawn: {error}"),
            Self::ExitedDuringStartup(said) => {
                write!(formatter, "exited before it answered: {said}")
            }
            Self::Timeout => formatter.write_str("never answered"),
            Self::Rpc(message) => write!(formatter, "node refused a call: {message}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// How to reach a node's RPC.
///
/// Cookie authentication rather than a fixed user and password, because the
/// index authenticates by cookie file and setting a user and password on the
/// node suppresses the cookie entirely. One mechanism for both.
#[derive(Clone, Debug)]
pub struct Rpc {
    url: String,
    cookie: PathBuf,
}

impl Rpc {
    /// A fresh client.
    ///
    /// # Errors
    ///
    /// If the client cannot be built.
    pub fn client(&self) -> Result<Client, ChainError> {
        // Retried, because a node under load transiently refuses a connection
        // on loopback and answers a moment later. Reported as a failure it
        // would look like a broken node, and the test that saw it would blame
        // whatever it was actually testing.
        retrying(|| {
            let client = Client::new(&self.url, Auth::CookieFile(self.cookie.clone()))
                .map_err(|error| ChainError::Rpc(error.to_string()))?;
            client
                .get_block_count()
                .map_err(|error| ChainError::Rpc(error.to_string()))?;
            Ok(client)
        })
    }

    /// A client scoped to one named wallet.
    ///
    /// # Errors
    ///
    /// If the client cannot be built.
    pub fn wallet_client(&self, wallet: &str) -> Result<Client, ChainError> {
        retrying(|| {
            let client = Client::new(
                &format!("{}/wallet/{wallet}", self.url),
                Auth::CookieFile(self.cookie.clone()),
            )
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
            // Probed with a call whose response shape has been stable across
            // node versions. `getwalletinfo` has not: this client is pinned to
            // what the rest of the repository uses, and the node is newer than
            // it, so a richer probe fails to deserialize a perfectly healthy
            // answer.
            client
                .get_block_count()
                .map_err(|error| ChainError::Rpc(error.to_string()))?;
            Ok(client)
        })
    }

    /// The URL, for a service that needs to be told.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The cookie file, for a service that authenticates with it.
    #[must_use]
    pub fn cookie(&self) -> &Path {
        &self.cookie
    }
}

/// A regtest node on a private port with a private data directory.
#[derive(Debug)]
pub struct CoreNode {
    /// Held for this node's whole life, so a third one waits for a second to
    /// finish rather than joining them.
    _permit: Permit,
    child: Option<Child>,
    rpc: Rpc,
    directory: PathBuf,
    rpc_port: u16,
    p2p_port: u16,
}

impl CoreNode {
    /// Start one, retrying if a port is taken from under it.
    ///
    /// A free port is found by binding and releasing, so between the release
    /// and the node binding, anything else on the machine may take it — and
    /// with a test suite running in parallel, something else usually is. The
    /// node then exits during startup, which is indistinguishable from a
    /// broken binary unless it is retried.
    ///
    /// # Errors
    ///
    /// Any of [`ChainError`], after several attempts.
    pub fn start(binaries: &ChainBinaries) -> Result<Self, ChainError> {
        let mut last = ChainError::Timeout;
        for _ in 0..6 {
            match Self::start_once(binaries) {
                Ok(node) => return Ok(node),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn start_once(binaries: &ChainBinaries) -> Result<Self, ChainError> {
        let permit = Permit::acquire();
        let [rpc_port, p2p_port] = free_ports::<2>()?;
        // Named for this node and no other. It was once named for the RPC
        // port, which reads as unique and is not: a port is released when its
        // node stops and handed straight back out, so a later node opened an
        // earlier one's data directory -- its chain, its wallets, its mempool.
        //
        // What that produced was not an obvious collision. bitcoind serves RPC
        // while it is still loading the block index, so the new node read a
        // height of zero from a chain that already had a hundred blocks, mined
        // a hundred more on top, and every test on it then reasoned about a
        // chain twice as long as it believed. The visible symptom was a reorg
        // that undid the wrong block, several layers away from the cause.
        let ordinal = NEXT_NODE.fetch_add(1, atomic::Ordering::Relaxed);
        let directory =
            std::env::temp_dir().join(format!("roundtable-chain-{}-{ordinal}", std::process::id()));
        // Belt and braces: a directory this node did not make is one it must
        // not adopt, whatever left it there.
        let _ = fs::remove_dir_all(&directory);
        let datadir = directory.join("bitcoind");
        fs::create_dir_all(&datadir).map_err(ChainError::Io)?;

        let rpc = Rpc {
            url: format!("http://127.0.0.1:{rpc_port}"),
            // Written by bitcoind on start, under the network subdirectory.
            cookie: datadir.join("regtest").join(".cookie"),
        };

        let child = Command::new(binaries.bitcoind())
            .arg("-regtest")
            .arg(format!("-datadir={}", datadir.display()))
            .arg("-server=1")
            // Listening, but only on loopback and to nobody in particular. The
            // index fetches blocks over p2p rather than RPC, so a node with no
            // p2p port is a node it cannot index -- while seeds, discovery and
            // outbound connections stay off, so the test never reaches the
            // network.
            .arg("-listen=1")
            .arg("-bind=127.0.0.1")
            .arg(format!("-port={p2p_port}"))
            .arg("-discover=0")
            .arg("-dnsseed=0")
            .arg("-fixedseeds=0")
            // No connection cap. One was set here to limit resources and it
            // starved the only peer that matters: Bitcoin Core reserves most of
            // that budget for outbound slots, so a small cap leaves nothing
            // inbound, the index's peer connection is accepted at TCP level and
            // dropped immediately, and electrs dies with "receiving on an empty
            // and disconnected channel" -- which says nothing about a
            // connection limit. Isolation comes from having no peers to find,
            // not from refusing the one we want.
            .arg("-rpcbind=127.0.0.1")
            .arg("-rpcallowip=127.0.0.1")
            .arg(format!("-rpcport={rpc_port}"))
            .arg("-fallbackfee=0.0002")
            // Required by the index, and by any test that looks up a
            // transaction it did not itself watch for.
            .arg("-txindex=1")
            .arg("-printtoconsole=0")
            .args(&binaries.extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(ChainError::Spawn)?;

        let mut node = Self {
            _permit: permit,
            child: Some(child),
            rpc,
            directory,
            rpc_port,
            p2p_port,
        };
        node.await_rpc()?;
        // And the peer port, separately. The index fetches blocks over the peer
        // protocol, and a node whose RPC answers is not necessarily one whose
        // peer listener is up -- so an index started on the strength of the RPC
        // races it and dies with "receiving on an empty and disconnected
        // channel", which says nothing about the actual cause.
        node.await_p2p()?;
        Ok(node)
    }

    /// How to reach it.
    #[must_use]
    pub fn rpc(&self) -> &Rpc {
        &self.rpc
    }

    /// Its data directory, for a service that reads the chain files directly.
    #[must_use]
    pub fn datadir(&self) -> PathBuf {
        self.directory.join("bitcoind")
    }

    /// Its working directory, for anything started alongside it.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Stop it, keeping its chain.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn await_rpc(&mut self) -> Result<(), ChainError> {
        for _ in 0..STARTUP_POLLS {
            // The cookie is written after the RPC port is bound, so a client
            // built before it exists fails for a reason that has nothing to do
            // with the node being unready.
            if !self.rpc.cookie.exists() {
                if let Some(child) = self.child.as_mut() {
                    match child.try_wait() {
                        Ok(Some(_)) => return Err(ChainError::ExitedDuringStartup(String::new())),
                        Ok(None) => {}
                        Err(error) => return Err(ChainError::Io(error)),
                    }
                }
                std::thread::sleep(POLL_INTERVAL);
                continue;
            }
            if Client::new(&self.rpc.url, Auth::CookieFile(self.rpc.cookie.clone()))
                .ok()
                .and_then(|client| client.get_block_count().ok())
                .is_some()
            {
                return Ok(());
            }
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) => return Err(ChainError::ExitedDuringStartup(String::new())),
                    Ok(None) => {}
                    Err(error) => return Err(ChainError::Io(error)),
                }
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        Err(ChainError::Timeout)
    }

    /// The port its RPC listens on.
    #[must_use]
    pub fn rpc_port(&self) -> u16 {
        self.rpc_port
    }

    fn await_p2p(&mut self) -> Result<(), ChainError> {
        for _ in 0..STARTUP_POLLS {
            if std::net::TcpStream::connect(("127.0.0.1", self.p2p_port)).is_ok() {
                return Ok(());
            }
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) => return Err(ChainError::ExitedDuringStartup(String::new())),
                    Ok(None) => {}
                    Err(error) => return Err(ChainError::Io(error)),
                }
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        Err(ChainError::Timeout)
    }

    /// A fresh address from a named wallet, creating the wallet if needed.
    ///
    /// Here rather than in each test, so a test that wants somewhere to send
    /// coins does not have to grow an RPC client and learn which calls this
    /// node version will deserialize.
    ///
    /// # Errors
    ///
    /// If the node refuses.
    pub fn fresh_address(&self, wallet: &str) -> Result<String, ChainError> {
        let _ = self
            .rpc
            .client()?
            .create_wallet(wallet, None, None, None, None);
        let client = self.rpc.wallet_client(wallet)?;
        Ok(client
            .get_new_address(None, None)
            .map_err(|error| ChainError::Rpc(error.to_string()))?
            .assume_checked()
            .to_string())
    }

    /// The port its peer protocol listens on, which the index needs.
    #[must_use]
    pub fn p2p_port(&self) -> u16 {
        self.p2p_port
    }
}

impl Drop for CoreNode {
    fn drop(&mut self) {
        self.stop();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// Try something that a loaded node may transiently refuse.
///
/// Only for calls that are safe to repeat: building a client and asking it a
/// question. Never wrap a call that changes the chain, because a retry after a
/// timeout would mine or send twice.
fn retrying<T>(mut attempt: impl FnMut() -> Result<T, ChainError>) -> Result<T, ChainError> {
    let mut last = ChainError::Timeout;
    for _ in 0..40 {
        match attempt() {
            Ok(value) => return Ok(value),
            Err(error) => last = error,
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    Err(last)
}

/// Reserve several distinct ports at once.
///
/// Binding and releasing one at a time does not give distinct ports: the
/// operating system will happily hand back the one just freed, so two
/// consecutive calls routinely return the same number. A process told to bind
/// both then fails with "address already in use" — which is what happened here,
/// and which looks exactly like a genuine port conflict with something else on
/// the machine.
///
/// Every listener is held until all of them are chosen, so they cannot collide
/// with each other. They can still collide with something outside this process
/// between release and use, which is what the start retry is for.
fn free_ports<const N: usize>() -> Result<[u16; N], ChainError> {
    let mut held = Vec::with_capacity(N);
    let mut ports = [0_u16; N];
    for port in &mut ports {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(ChainError::NoPort)?;
        *port = listener.local_addr().map_err(ChainError::NoPort)?.port();
        held.push(listener);
    }
    Ok(ports)
}

/// A regtest wallet that can fund things and move the chain.
///
/// Regtest coins have to come from somewhere, and every test that spends needs
/// a coin first. This is the somewhere.
pub struct Miner {
    client: Client,
    rpc: Rpc,
    address: bdk_bitcoind_rpc::bitcoincore_rpc::bitcoin::Address,
}

impl Miner {
    /// Create a wallet and mine enough for its coins to be spendable.
    ///
    /// Regtest coinbase outputs mature after a hundred blocks, so a miner that
    /// only mined what it needed would produce coins nothing can spend.
    ///
    /// # Errors
    ///
    /// If the node refuses any of it.
    pub fn create_and_mature(node: &CoreNode) -> Result<Self, ChainError> {
        let base = node.rpc();
        let _ = base
            .client()?
            .create_wallet("miner", None, None, None, None);
        let client = base.wallet_client("miner")?;

        let address = retrying(|| {
            client
                .get_new_address(None, None)
                .map(bdk_bitcoind_rpc::bitcoincore_rpc::bitcoin::Address::assume_checked)
                .map_err(|error| ChainError::Rpc(error.to_string()))
        })?;
        let miner = Self {
            client,
            rpc: base.clone(),
            address,
        };
        // A hundred and one, because a regtest coinbase matures after a
        // hundred: a miner that mined only what it needed would produce coins
        // nothing can spend.
        miner.mine_to_height(101)?;
        Ok(miner)
    }

    /// Pay an address, returning the transaction that did it.
    ///
    /// # Errors
    ///
    /// If the node refuses the send.
    /// The address this miner pays itself.
    #[must_use]
    pub fn address(&self) -> String {
        self.address.to_string()
    }

    pub fn fund(&self, address: &str, sats: u64) -> Result<String, ChainError> {
        let address: bdk_bitcoind_rpc::bitcoincore_rpc::bitcoin::Address<_> = address
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable address".to_owned()))?;
        let amount = bdk_bitcoind_rpc::bitcoincore_rpc::bitcoin::Amount::from_sat(sats);
        self.client
            .send_to_address(
                &address.assume_checked(),
                amount,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .map(|txid| txid.to_string())
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }

    /// Mine `count` blocks.
    ///
    /// Retried by *height* rather than by repeating the call. Mining is not
    /// idempotent, so a blind retry after a timeout would mine twice — but a
    /// call that never reached the node left the height where it was, and
    /// checking that is the difference between recovering and compounding.
    ///
    /// It mines *at least* `count`. A retry that could not read the height back
    /// may mine again, so a caller that needs an exact height should read it
    /// rather than compute it. Overshooting is harmless; the alternative is a
    /// retry that gives up and leaves the chain short.
    ///
    /// # Errors
    ///
    /// If the node refuses, or the height does not move.
    pub fn mine(&self, count: u64) -> Result<(), ChainError> {
        let target = self.height()? + count;
        self.mine_to_height(target)
    }

    fn mine_to_height(&self, target: u64) -> Result<(), ChainError> {
        let deadline = Instant::now() + MINING_TIMEOUT;
        let mut attempts = 0_usize;
        for _ in 0..40 {
            // Before every read and every ask: no blocks in flight.
            //
            // A `generatetoaddress` whose response is lost -- on a loaded
            // machine the connection itself fails, and the node mines anyway --
            // leaves this loop with a stale height and a call still running.
            // Asking again then puts two in flight, both apply, and mining
            // carries on after this function has returned. Nothing about that
            // looks like a mining bug afterwards: the caller sees a chain that
            // grew behind its back, so it records a height, mines one block,
            // undoes one block, and finds its transaction confirmed in a block
            // *below* the height it recorded.
            self.settle_until(deadline)?;
            let height = match self.height() {
                Ok(height) => height,
                // Could not even ask. Wait and try again rather than assume.
                Err(_) => {
                    std::thread::sleep(POLL_INTERVAL);
                    continue;
                }
            };
            if Instant::now() >= deadline {
                return Err(ChainError::Timeout);
            }
            if height >= target {
                return Ok(());
            }
            // Bounded, and small. This loop used to retry as often as it
            // iterated, and on a loaded machine the node refuses a loopback
            // connection transiently -- so a failed call became another call,
            // and another, while every one of them that *had* reached the node
            // sat queued. The node then worked through them all, mining for the
            // rest of the test: heights climbing between two adjacent
            // statements, and a transaction confirmed in a block the test had
            // already recorded as being behind it.
            if attempts >= MINE_ATTEMPTS {
                return Err(ChainError::Timeout);
            }
            attempts += 1;
            // Only the shortfall, so a partially applied call is not repeated
            // in full.
            if mining_rpc::generate_once(
                &self.rpc,
                target - height,
                &self.address.to_string(),
                deadline,
            )
            .is_err()
            {
                // A call that failed may still have arrived. Long enough that a
                // queued request has started, so the settle at the top of the
                // next turn can see it.
                std::thread::sleep(
                    GENERATE_GRACE.min(deadline.saturating_duration_since(Instant::now())),
                );
            }
        }
        Err(ChainError::Timeout)
    }

    /// Wait until blocks stop arriving.
    ///
    /// A `generatetoaddress` whose response is lost keeps running at the node,
    /// so reaching the target height does not prove mining has *stopped* — a
    /// retry's blocks can still be in flight. Returning then hands the caller a
    /// chain that grows underneath whatever it does next.
    ///
    /// A stable height alone is insufficient: generation can spend an entire
    /// polling window between blocks. The pinned JSON-RPC transport can also
    /// resend a request after a response-read failure, so even a successful
    /// call may leave another generation command running. Require Core's RPC
    /// activity to be quiet as well as consecutive agreeing height reads.
    fn settle(&self) -> Result<(), ChainError> {
        self.settle_until(Instant::now() + MINING_TIMEOUT)
    }

    fn settle_until(&self, deadline: Instant) -> Result<(), ChainError> {
        let mut previous = self.height()?;
        let mut agreed = 0_usize;
        let mut reported_active = false;
        while Instant::now() < deadline {
            std::thread::sleep(POLL_INTERVAL);
            let height = self.height()?;
            if self.generation_active()? {
                agreed = 0;
                if !reported_active {
                    eprintln!("chain fixture: awaiting active generation RPC at height {height}");
                    reported_active = true;
                }
            } else if height == previous {
                agreed += 1;
                if agreed >= QUIET_POLLS && Instant::now() < deadline {
                    return Ok(());
                }
            } else {
                agreed = 0;
            }
            previous = height;
        }
        Err(ChainError::Timeout)
    }

    fn generation_active(&self) -> Result<bool, ChainError> {
        use bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::serde_json::Value;
        let info: Value = self
            .client
            .call("getrpcinfo", &[])
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
        let commands = info
            .get("active_commands")
            .and_then(Value::as_array)
            .ok_or_else(|| ChainError::Rpc("getrpcinfo omitted active_commands".to_owned()))?;
        for command in commands {
            let method = command
                .get("method")
                .and_then(Value::as_str)
                .ok_or_else(|| ChainError::Rpc("getrpcinfo omitted command method".to_owned()))?;
            if matches!(
                method,
                "generatetoaddress" | "generatetodescriptor" | "generateblock"
            ) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The current height.
    ///
    /// # Errors
    ///
    /// If the node refuses.
    pub fn height(&self) -> Result<u64, ChainError> {
        self.client
            .get_block_count()
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }

    /// How deep a transaction is, or zero if it is not in a block.
    ///
    /// # Errors
    ///
    /// If the node refuses. A transaction it has never heard of is not an
    /// error: it is zero confirmations, which is what an unbroadcast spend
    /// looks like too.
    pub fn confirmations(&self, txid: &str) -> Result<u32, ChainError> {
        let parsed = txid
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable txid".to_owned()))?;
        match self.client.get_raw_transaction_info(&parsed, None) {
            Ok(info) => Ok(info.confirmations.unwrap_or(0)),
            Err(bdk_bitcoind_rpc::bitcoincore_rpc::Error::JsonRpc(
                bdk_bitcoind_rpc::bitcoincore_rpc::jsonrpc::Error::Rpc(error),
            )) if error.code == -5 => Ok(0),
            Err(error) => Err(ChainError::Rpc(error.to_string())),
        }
    }

    /// Resolve the recipient value, fee and input count using the node's transaction index.
    pub fn payment_amounts(
        &self,
        txid: &str,
        recipient: &str,
    ) -> Result<(u64, u64, usize), ChainError> {
        use bdk_bitcoind_rpc::bitcoincore_rpc::bitcoin::{Address, Network, Txid};
        let fail = |error: String| ChainError::Rpc(error);
        let id: Txid = txid
            .parse()
            .map_err(|_| fail("invalid transaction id".into()))?;
        let address = recipient
            .parse::<Address<_>>()
            .map_err(|_| fail("invalid destination".into()))?
            .require_network(Network::Regtest)
            .map_err(|_| fail("regtest destination required".into()))?;
        let tx = self
            .client
            .get_raw_transaction(&id, None)
            .map_err(|e| fail(e.to_string()))?;
        let mut input_value = 0u64;
        for input in &tx.input {
            let prev = input.previous_output;
            let parent = self
                .client
                .get_raw_transaction(&prev.txid, None)
                .map_err(|e| fail(e.to_string()))?;
            let output = parent
                .output
                .get(prev.vout as usize)
                .ok_or_else(|| fail("missing previous output".into()))?;
            input_value = input_value
                .checked_add(output.value.to_sat())
                .ok_or_else(|| fail("input value overflow".into()))?;
        }
        let outputs = tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
        let paid = tx
            .output
            .iter()
            .filter(|o| o.script_pubkey == address.script_pubkey())
            .map(|o| o.value.to_sat())
            .sum();
        let fee = input_value
            .checked_sub(outputs)
            .ok_or_else(|| fail("inputs below outputs".into()))?;
        Ok((paid, fee, tx.input.len()))
    }

    /// Whether Core currently holds this exact transaction in its mempool.
    ///
    /// # Errors
    /// If Core cannot provide a current mempool view.
    pub fn mempool_contains(&self, txid: &str) -> Result<bool, ChainError> {
        let parsed = txid
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable txid".to_owned()))?;
        self.client
            .get_raw_mempool()
            .map(|entries| entries.contains(&parsed))
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }

    /// Independently check a named coin including current mempool spends.
    /// Coinbase outputs are actionable only after the maturity boundary.
    ///
    /// # Errors
    /// If the current UTXO set cannot be queried.
    pub fn input_actionable(&self, txid: &str, vout: u32) -> Result<bool, ChainError> {
        let parsed = txid
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable txid".to_owned()))?;
        self.client
            .get_tx_out(&parsed, vout, Some(true))
            .map(|coin| coin.is_some_and(|coin| !coin.coinbase || coin.confirmations >= 100))
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }

    /// Find the output of `txid` paying `script`, as `(vout, sats)`.
    ///
    /// A wallet that pays an address does not get to choose which output it
    /// lands in — the change is as likely to be first — so a test that assumed
    /// vout zero would be testing the node's coin selection.
    ///
    /// # Errors
    ///
    /// If the node refuses or has never heard of the transaction.
    pub fn output_paying(
        &self,
        txid: &str,
        script: &[u8],
    ) -> Result<Option<(u32, u64)>, ChainError> {
        let parsed = txid
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable txid".to_owned()))?;
        let info = self
            .client
            .get_raw_transaction_info(&parsed, None)
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
        Ok(info.vout.iter().find_map(|output| {
            (output.script_pub_key.hex == script).then(|| (output.n, output.value.to_sat()))
        }))
    }

    /// Send a raw transaction, as hex, returning the txid the node reports.
    ///
    /// Hex rather than a parsed transaction on purpose: the fixture's node
    /// client carries its own copy of the bitcoin crate, and a caller built
    /// against a different one cannot hand a `Transaction` across that seam.
    /// Hex is the one representation both sides already agree on.
    ///
    /// # Errors
    ///
    /// If the node refuses it, with the node's own words — which is the whole
    /// value of broadcasting to a real one.
    pub fn broadcast_hex(&self, hex: &str) -> Result<String, ChainError> {
        self.client
            .send_raw_transaction(hex)
            .map(|txid| txid.to_string())
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }

    /// Where a transaction is, in words, for a failure message.
    ///
    /// A bare confirmation count says a test's expectation was wrong without
    /// saying what the chain actually did, and the difference between "in a
    /// block nobody undid" and "in a block below where the reorg stopped" is
    /// the whole diagnosis.
    #[must_use]
    pub fn where_is(&self, txid: &str) -> String {
        let Ok(parsed) = txid.parse() else {
            return "unparsable txid".to_owned();
        };
        match self.client.get_raw_transaction_info(&parsed, None) {
            Err(error) => format!("unknown to the node ({error})"),
            Ok(info) => {
                let height = info.blockhash.and_then(|hash| {
                    self.client
                        .get_block_info(&hash)
                        .ok()
                        .map(|block| block.height)
                });
                format!(
                    "confirmations={:?} blockhash={:?} block_height={height:?} tip={:?}",
                    info.confirmations,
                    info.blockhash.map(|hash| hash.to_string()),
                    self.height()
                )
            }
        }
    }

    /// Undo whichever block confirmed `txid`, returning it to the mempool.
    ///
    /// What a reorg test actually means, and immune to how many blocks exist:
    /// naming a height instead requires the caller to have read one that is
    /// still true, and a node the fixture asked to mine can be a few blocks
    /// further on than the last answer it gave.
    ///
    /// A transaction that is not in a block is already where this would leave
    /// it, so that is success rather than an error.
    ///
    /// # Errors
    ///
    /// If the node refuses, or has never heard of the transaction.
    pub fn unconfirm(&self, txid: &str) -> Result<(), ChainError> {
        let parsed = txid
            .parse()
            .map_err(|_| ChainError::Rpc("unparsable txid".to_owned()))?;
        let info = self
            .client
            .get_raw_transaction_info(&parsed, None)
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
        let Some(hash) = info.blockhash else {
            return Ok(());
        };
        self.client
            .invalidate_block(&hash)
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
        // Disconnecting a block is not instant, and a caller that asked for a
        // transaction to be unconfirmed means to see it unconfirmed next.
        self.settle()
    }

    /// Undo the last `count` blocks.
    ///
    /// This is what makes a reorg testable. Invalidating a block returns every
    /// transaction in it to the mempool and takes its confirmations back, which
    /// is the case a wallet must survive without releasing a latch — a
    /// confirmation is not a promise until it is deep.
    ///
    /// # Errors
    ///
    /// If the node refuses.
    pub fn reorg(&self, count: u64) -> Result<(), ChainError> {
        let tip = self.height()?;
        self.reorg_to(tip.saturating_sub(count))
    }

    /// Undo every block above `height`.
    ///
    /// Prefer this to [`Miner::reorg`] whenever the caller means "put the chain
    /// back where it was". [`Miner::mine`] mines *at least* what was asked, so
    /// a caller that mined one block and undoes one block has not necessarily
    /// undone its own work — it has undone one block of however many were
    /// actually produced. Reading the height first and naming it here is exact
    /// no matter how many blocks arrived.
    ///
    /// # Errors
    ///
    /// If the node refuses. Asking to undo blocks above the current tip is not
    /// an error; there is nothing to undo and the chain is already there.
    pub fn reorg_to(&self, height: u64) -> Result<(), ChainError> {
        if self.height()? <= height {
            return Ok(());
        }
        let hash = self
            .client
            .get_block_hash(height + 1)
            .map_err(|error| ChainError::Rpc(error.to_string()))?;
        self.client
            .invalidate_block(&hash)
            .map_err(|error| ChainError::Rpc(error.to_string()))
    }
}

/// A regtest address index, for a wallet that syncs through one.
pub struct Electrs {
    child: Option<Child>,
    port: u16,
    log: PathBuf,
}

impl Electrs {
    /// Start one against a running node.
    ///
    /// # Errors
    ///
    /// Any of [`ChainError`], and [`ChainError::Spawn`] in particular if this
    /// checkout has no `electrs`.
    pub fn start(binaries: &ChainBinaries, node: &CoreNode) -> Result<Self, ChainError> {
        let binary = binaries
            .electrs()
            .ok_or_else(|| ChainError::Spawn(io::Error::other("no electrs binary")))?;
        let db = node.directory().join("electrs");
        fs::create_dir_all(&db).map_err(ChainError::Io)?;

        // Two distinct ports, reserved together. Taken one at a time they can
        // be the same number, and electrs binds both.
        let [port, monitoring] = free_ports::<2>()?;
        let child = Command::new(binary)
            .arg("--network")
            .arg("regtest")
            .arg("--daemon-dir")
            .arg(node.datadir())
            .arg("--daemon-rpc-addr")
            .arg(format!("127.0.0.1:{}", node.rpc_port()))
            .arg("--daemon-p2p-addr")
            .arg(format!("127.0.0.1:{}", node.p2p_port()))
            .arg("--electrum-rpc-addr")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--db-dir")
            .arg(&db)
            .arg("--cookie-file")
            .arg(node.rpc().cookie())
            // Pinned, because the default is one fixed port per network and two
            // indexes on one machine would fight over it.
            .arg("--monitoring-addr")
            .arg(format!("127.0.0.1:{monitoring}"))
            .arg("--skip-block-download-wait")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            // Captured rather than discarded, so a failure can say what it
            // said. A fixture that reports only that something died sends
            // whoever reads the failure to reproduce it by hand.
            .stderr(std::fs::File::create(db.join("electrs.log")).map_err(ChainError::Io)?)
            .spawn()
            .map_err(ChainError::Spawn)?;

        let mut index = Self {
            child: Some(child),
            port,
            log: db.join("electrs.log"),
        };
        index.await_listening()?;
        Ok(index)
    }

    /// Where a wallet connects.
    #[must_use]
    pub fn url(&self) -> String {
        format!("tcp://127.0.0.1:{}", self.port)
    }

    /// The port it listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    fn await_listening(&mut self) -> Result<(), ChainError> {
        // Far longer than a node needs to answer, because an index does not
        // listen until it has caught up with the chain -- and under load, with
        // another node running beside it, that is not quick.
        for _ in 0..INDEX_STARTUP_POLLS {
            if std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return Ok(());
            }
            // If it has exited, waiting the full timeout only turns a clear
            // failure into a slow one -- and what it said is the whole reason
            // its output is captured rather than discarded.
            if let Some(child) = self.child.as_mut() {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        let said = std::fs::read_to_string(&self.log).unwrap_or_default();
                        let tail: String = said
                            .lines()
                            .rev()
                            .take(6)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect::<Vec<_>>()
                            .join(" | ");
                        return Err(ChainError::ExitedDuringStartup(tail));
                    }
                    Ok(None) => {}
                    Err(error) => return Err(ChainError::Io(error)),
                }
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        Err(ChainError::Timeout)
    }
}

impl Drop for Electrs {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
