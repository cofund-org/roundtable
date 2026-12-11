//! A Post-quantum seat's SHRINCS custody from the table's recovery words
//! (`docs/p2mr-multisig-spec.md` §1), with key generation spread over many short turns.
//!
//! A static key costs about 34.5 million SHA-256 compressions: 10 to 30 seconds in the
//! browser. The page's wallet worker has no threads and must keep answering the page, so this
//! custody never generates a static key inside a call. [`P2mrSeedCustody::keys`] refuses until
//! the key is ready and queues its generation; [`step`] computes a few of its 1,024 tree-cache
//! nodes, and the browser host runs [`run_for`] from its event loop
//! (`crate::wallet::browser_host::tick`, after each binding call and about every 100 ms) within
//! a small time budget. The coordinator asks again in a later turn: formation retries its
//! enrollment on every poll, and a new device record keeps its drawn device id until the key
//! is ready.
//!
//! Signing, checkpoints and device records delegate to the account key's own custody: a
//! stateful signature rebuilds the static key from its stored tree cache, which costs one XMSS
//! tree and one 64-leaf subtree, not the whole tree; a stateless one needs no tree at all, only
//! the words and the public key, so a restored seat signs for its old keys without
//! regenerating them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use roundtable::wallet_signer::p2mr::{P2mrCustody, P2mrKeys};
use roundtable::wallet_signer::Refused;
use roundtable_p2mr::{AccountKey, DeviceId, StaticKeyBuilder};

/// One static key: the setup id and the device id.
type Request = ([u8; 32], [u8; 20]);

/// Tree-cache nodes computed per step: about 33,700 SHA-256 compressions each.
pub const NODES_PER_STEP: usize = 1;

enum Generation {
    Running(Box<StaticKeyBuilder>),
    Ready {
        static_key: [u8; 49],
        identity_key: [u8; 49],
        cache: Arc<Vec<u8>>,
    },
    Failed,
}

struct Shared {
    account: AccountKey,
    jobs: Mutex<BTreeMap<Request, Generation>>,
}

/// Every custody with a key still being generated. Dropped custodies fall out.
static QUEUE: Mutex<Vec<Weak<Shared>>> = Mutex::new(Vec::new());

/// The account key `m/360'/1'/0'` of one table's recovery words, with its key generations.
#[derive(Clone)]
pub struct P2mrSeedCustody(Arc<Shared>);

impl P2mrSeedCustody {
    /// Custody of the table's recovery words, from their 64-byte BIP-39 seed (empty passphrase).
    pub fn from_bip39_seed(seed: &[u8; 64]) -> Self {
        Self::from_account(AccountKey::from_bip39_seed(seed))
    }

    /// Custody of an account key, for tests.
    pub fn from_account(account: AccountKey) -> Self {
        Self(Arc::new(Shared {
            account,
            jobs: Mutex::new(BTreeMap::new()),
        }))
    }

    /// How far the generation of the key for `setup` and `device` has come: computed and
    /// total tree-cache nodes. `None` if it was never asked for. For a progress display; no
    /// page shows one yet.
    #[allow(dead_code)]
    pub fn progress(&self, setup: [u8; 32], device: [u8; 20]) -> Option<(usize, usize)> {
        let jobs = self.0.jobs.lock().ok()?;
        match jobs.get(&(setup, device))? {
            Generation::Running(builder) => Some(builder.progress()),
            Generation::Ready { .. } | Generation::Failed => Some((1024, 1024)),
        }
    }
}

fn enqueue(shared: &Arc<Shared>) {
    if let Ok(mut queue) = QUEUE.lock() {
        queue.retain(|weak| weak.strong_count() > 0);
        if !queue
            .iter()
            .any(|weak| weak.ptr_eq(&Arc::downgrade(shared)))
        {
            queue.push(Arc::downgrade(shared));
        }
    }
}

impl Shared {
    /// Advance this custody's first running generation by `nodes` nodes. Returns whether any
    /// generation is still running afterwards.
    fn step(&self, nodes: usize) -> bool {
        let Ok(mut jobs) = self.jobs.lock() else {
            return false;
        };
        let Some((request, generation)) = jobs
            .iter_mut()
            .find(|(_, generation)| matches!(generation, Generation::Running(_)))
        else {
            return false;
        };
        let request = *request;
        let Generation::Running(builder) = generation else {
            return false;
        };
        if builder.step(nodes) {
            let Generation::Running(builder) = std::mem::replace(generation, Generation::Failed)
            else {
                return false;
            };
            *generation = match builder.finish() {
                Ok(key) => Generation::Ready {
                    static_key: *key.key().as_bytes(),
                    identity_key: *self.account.identity_key(&request.0).key().as_bytes(),
                    cache: Arc::new(key.cache_bytes()),
                },
                Err(_) => Generation::Failed,
            };
        }
        jobs.values()
            .any(|generation| matches!(generation, Generation::Running(_)))
    }
}

/// Advance the queued key generations by up to `nodes` tree-cache nodes, oldest custody first.
/// Returns whether work remains.
pub fn step(nodes: usize) -> bool {
    let mut remaining = nodes;
    while remaining > 0 {
        let next = QUEUE.lock().ok().and_then(|mut queue| {
            queue.retain(|weak| weak.strong_count() > 0);
            queue.first().and_then(Weak::upgrade)
        });
        let Some(shared) = next else {
            return false;
        };
        let more = shared.step(NODES_PER_STEP);
        remaining -= 1;
        if !more {
            if let Ok(mut queue) = QUEUE.lock() {
                queue.retain(|weak| {
                    weak.strong_count() > 0 && !weak.ptr_eq(&Arc::downgrade(&shared))
                });
            }
        }
    }
    pending()
}

/// Whether any key generation is queued.
pub fn pending() -> bool {
    QUEUE.lock().is_ok_and(|mut queue| {
        queue.retain(|weak| weak.strong_count() > 0);
        !queue.is_empty()
    })
}

/// Advance the queued key generations for about `budget`, one node at a time, and return
/// whether work remains. A node takes 10 to 30 ms in the browser.
pub fn run_for(budget: Duration) -> bool {
    let started = roundtable::clock::Instant::now();
    while pending() {
        step(NODES_PER_STEP);
        if started.elapsed() >= budget {
            break;
        }
    }
    pending()
}

impl P2mrCustody for P2mrSeedCustody {
    /// The keys for `device`, once generated. Until then this refuses, and the generation is
    /// queued for [`step`]; the coordinator asks again in a later turn.
    fn keys(&self, setup: [u8; 32], device: [u8; 20]) -> Result<P2mrKeys, Refused> {
        let mut jobs = self.0.jobs.lock().map_err(|_| Refused)?;
        match jobs.get(&(setup, device)) {
            Some(Generation::Ready {
                static_key,
                identity_key,
                cache,
            }) => Ok(P2mrKeys {
                static_key: *static_key,
                identity_key: *identity_key,
                cache: cache.to_vec(),
            }),
            Some(Generation::Running(_) | Generation::Failed) => Err(Refused),
            None => {
                let builder = self.0.account.static_key_builder(&setup, &DeviceId(device));
                jobs.insert((setup, device), Generation::Running(Box::new(builder)));
                drop(jobs);
                enqueue(&self.0);
                Err(Refused)
            }
        }
    }

    fn sign(
        &self,
        setup: [u8; 32],
        device: [u8; 20],
        cache: &[u8],
        sighash: &[u8; 32],
        path: roundtable_p2mr::SigningPath,
    ) -> Result<Vec<u8>, Refused> {
        self.0.account.sign(setup, device, cache, sighash, path)
    }

    fn sign_stateless(
        &self,
        setup: [u8; 32],
        device: [u8; 20],
        static_key: &[u8; 49],
        sighash: &[u8; 32],
    ) -> Result<Vec<u8>, Refused> {
        self.0
            .account
            .sign_stateless(setup, device, static_key, sighash)
    }

    fn seal_checkpoint(
        &self,
        setup: [u8; 32],
        seat: u8,
        device: [u8; 20],
        checkpoint: &roundtable_p2mr::Checkpoint,
        nonce: [u8; 12],
    ) -> Result<Vec<u8>, Refused> {
        self.0
            .account
            .seal_checkpoint(setup, seat, device, checkpoint, nonce)
    }

    fn open_checkpoint(
        &self,
        setup: [u8; 32],
        seat: u8,
        device: [u8; 20],
        sealed: &[u8],
    ) -> Result<roundtable_p2mr::Checkpoint, Refused> {
        self.0.account.open_checkpoint(setup, seat, device, sealed)
    }

    fn sign_device_record(
        &self,
        setup: [u8; 32],
        record: &roundtable_p2mr::DeviceRecord,
    ) -> Result<Vec<u8>, Refused> {
        self.0.account.sign_device_record(setup, record)
    }
}
