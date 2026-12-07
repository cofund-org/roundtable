//! Resumable bounded BDK range acquisition. No sockets, clocks or storage.
//! A host performs the returned read and submits its exact handle. Only a
//! completed range exposes an update, including any negative history evidence.
//! The range/chain algorithm follows the vendored BDK Electrum adapter; Merkle
//! verification uses this crate's shared RPC validator.
use crate::electrum::{Command, Error};
use bdk_core::{
    spk_client::{FullScanResponse, SpkWithExpectedTxids},
    BlockId, CheckPoint, ConfirmationBlockTime, TxUpdate,
};
use bitcoin::{block::Header, BlockHash, Transaction, Txid};
use roundtable_core::transport::{
    authority::AdmissionGate,
    memory::MemoryGuard,
    time::{Deadline, Moment},
};
use std::{
    collections::{BTreeMap, HashSet, VecDeque},
    sync::Arc,
};

const MAX_SCRIPTS: usize = 20;
const MAX_HISTORY: usize = 2_000;
const SUFFIX: u32 = 8;

pub struct HistoryEntry {
    pub txid: Txid,
    pub height: i32,
}
pub enum Query {
    Tip,
    Headers { start: u32, count: u32 },
    Header(u32),
    Histories(Vec<bitcoin::ScriptBuf>),
    Transaction(Txid),
    HeaderBatch(Vec<u32>),
    Proofs(Vec<(Txid, u32)>),
}

pub enum Reply {
    Tip {
        height: u32,
        header: Header,
    },
    Headers(Vec<Header>),
    Header(Header),
    Histories(Vec<Vec<HistoryEntry>>),
    Transaction(Arc<Transaction>),
    /// Untrusted Electrum proof JSON. Validated against the acquired header.
    Proofs(Vec<serde_json::Value>),
}

pub struct Request {
    owner: Arc<()>,
    serial: u32,
    query: Query,
}
impl Request {
    pub fn query(&self) -> &Query {
        &self.query
    }
}
pub struct Output<K> {
    pub update: FullScanResponse<K>,
    pub next: u32,
    pub unused: u32,
    /// Must follow the update through its eventual wallet commit.
    pub memory: MemoryGuard,
}
pub enum Progress<K> {
    Read(Request),
    Yield,
    Complete(Output<K>),
}
enum Stage {
    Tip,
    Suffix {
        height: u32,
        header: Header,
    },
    Agreement,
    Histories,
    ApplyHistory,
    Entries,
    Transaction(HistoryEntry),
    Anchors,
    AnchorHeaders {
        entries: Vec<HistoryEntry>,
        missing: Vec<u32>,
    },
    AnchorProofs(Vec<HistoryEntry>),
    VerifyAnchors,
    RetryHeader {
        entry: HistoryEntry,
        proof: serde_json::Value,
    },
    Finish,
    Stopped,
}
/// A script and its real descriptor position, including across keychains.
pub type IndexedScript<K> = ((K, u32), SpkWithExpectedTxids);

pub struct Scan<K> {
    owner: Arc<()>,
    authority: AdmissionGate,
    until: Deadline,
    memory: MemoryGuard,
    serial: u32,
    pending: Option<u32>,
    stage: Stage,
    scripts: Vec<IndexedScript<K>>,
    checkpoint: CheckPoint,
    latest: BTreeMap<u32, BlockHash>,
    histories: VecDeque<Vec<HistoryEntry>>,
    script_cursor: usize,
    entries: VecDeque<HistoryEntry>,
    anchors: VecDeque<HistoryEntry>,
    proofs: VecDeque<(HistoryEntry, serde_json::Value)>,
    headers: BTreeMap<u32, Header>,
    update: TxUpdate<ConfirmationBlockTime>,
    active: BTreeMap<K, u32>,
    next: u32,
    unused: u32,
    stop_gap: u32,
    start_time: u64,
}
impl<K: Ord + Clone> Scan<K> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        checkpoint: CheckPoint,
        keychain: K,
        scripts: Vec<(u32, SpkWithExpectedTxids)>,
        start_time: u64,
        stop_gap: u32,
        unused: u32,
        authority: AdmissionGate,
        until: Deadline,
        memory: MemoryGuard,
    ) -> Result<Self, Error> {
        if scripts.len() > MAX_SCRIPTS {
            return Err(Error::Limit);
        }
        Self::from_keychains(
            checkpoint,
            scripts
                .into_iter()
                .map(|(index, script)| ((keychain.clone(), index), script))
                .collect(),
            start_time,
            stop_gap,
            unused,
            authority,
            until,
            memory,
        )
    }

    /// A bounded history request. A revealed-address scan can cross into the
    /// next keychain; discovery with a stop gap always belongs to one branch.
    #[allow(clippy::too_many_arguments)]
    pub fn from_keychains(
        checkpoint: CheckPoint,
        scripts: Vec<IndexedScript<K>>,
        start_time: u64,
        stop_gap: u32,
        unused: u32,
        authority: AdmissionGate,
        until: Deadline,
        memory: MemoryGuard,
    ) -> Result<Self, Error> {
        if scripts.len() > MAX_SCRIPTS
            || stop_gap == 0
            || unused >= stop_gap
            || scripts.iter().any(|((_, index), _)| *index >= (1 << 31))
            || scripts.windows(2).any(|p| {
                let (first, i) = &p[0].0;
                let (second, j) = &p[1].0;
                if first == second {
                    i.checked_add(1) != Some(*j)
                } else {
                    first > second || *j != 0 || stop_gap != u32::MAX || unused != 0
                }
            })
        {
            return Err(Error::Limit);
        }
        let required = scripts
            .iter()
            .try_fold(8192usize, |sum, (_, s)| {
                sum.checked_add(s.spk.len().saturating_mul(2))?
                    .checked_add(s.expected_txids.len().saturating_mul(64))
            })
            .ok_or(Error::Limit)?;
        if !memory.charge(required) {
            return Err(Error::Limit);
        }
        let next = scripts.first().map_or(0, |((_, index), _)| *index);
        Ok(Self {
            owner: Arc::new(()),
            authority,
            until,
            memory,
            serial: 0,
            pending: None,
            stage: Stage::Tip,
            scripts,
            checkpoint,
            latest: BTreeMap::new(),
            histories: VecDeque::new(),
            script_cursor: 0,
            entries: VecDeque::new(),
            anchors: VecDeque::new(),
            proofs: VecDeque::new(),
            headers: BTreeMap::new(),
            update: TxUpdate::default(),
            active: BTreeMap::new(),
            next,
            unused,
            stop_gap,
            start_time,
        })
    }
    fn check(&mut self, now: Moment) -> Result<(), Error> {
        if matches!(self.stage, Stage::Stopped) {
            return Err(Error::Stale);
        }
        if !self.authority.is_current() || self.until.check(now).is_err() {
            self.cancel();
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub fn cancel(&mut self) {
        self.stage = Stage::Stopped;
        self.pending = None;
    }
    /// At most one read or one local transition per call. Yield returns control
    /// to the host's turn budget; it never renews the operation deadline.
    pub fn advance(&mut self, now: Moment) -> Result<Progress<K>, Error> {
        let result = self.advance_inner(now);
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn advance_inner(&mut self, now: Moment) -> Result<Progress<K>, Error> {
        self.check(now)?;
        if self.pending.is_some() {
            return Ok(Progress::Yield);
        }
        let query = match &self.stage {
            Stage::Tip => Query::Tip,
            Stage::Suffix { height, .. } => {
                let start = height.saturating_sub(SUFFIX - 1);
                Query::Headers {
                    start,
                    count: height - start + 1,
                }
            }
            Stage::Agreement => {
                let block = self.checkpoint.block_id();
                if let Some(hash) = self.latest.get(&block.height).copied() {
                    self.agree(hash)?;
                    return Ok(Progress::Yield);
                }
                Query::Header(block.height)
            }
            Stage::Histories => {
                if self.scripts.is_empty() {
                    self.stage = Stage::Finish;
                    return Ok(Progress::Yield);
                }
                Query::Histories(self.scripts.iter().map(|(_, s)| s.spk.clone()).collect())
            }
            Stage::ApplyHistory => {
                self.apply_history()?;
                return Ok(Progress::Yield);
            }
            Stage::Entries => {
                self.stage = match self.entries.pop_front() {
                    Some(entry) => Stage::Transaction(entry),
                    None => Stage::Anchors,
                };
                return Ok(Progress::Yield);
            }
            Stage::Transaction(entry) => Query::Transaction(entry.txid),
            Stage::Anchors => {
                let count = self.anchors.len().min(20);
                if count == 0 {
                    self.stage = Stage::Finish;
                } else {
                    let entries = self.anchors.drain(..count).collect::<Vec<_>>();
                    let missing = entries
                        .iter()
                        .map(|e| e.height as u32)
                        .filter(|h| !self.headers.contains_key(h))
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect::<Vec<_>>();
                    self.stage = if missing.is_empty() {
                        Stage::AnchorProofs(entries)
                    } else {
                        Stage::AnchorHeaders { entries, missing }
                    };
                }
                return Ok(Progress::Yield);
            }
            Stage::AnchorHeaders { missing, .. } => Query::HeaderBatch(missing.clone()),
            Stage::AnchorProofs(entries) => {
                Query::Proofs(entries.iter().map(|e| (e.txid, e.height as u32)).collect())
            }
            Stage::VerifyAnchors => {
                if let Some((entry, proof)) = self.proofs.pop_front() {
                    let header = *self
                        .headers
                        .get(&(entry.height as u32))
                        .ok_or(Error::Binding)?;
                    if self.anchor(&entry, header, &proof).is_err() {
                        self.stage = Stage::RetryHeader { entry, proof };
                    }
                } else {
                    self.stage = Stage::Anchors;
                }
                return Ok(Progress::Yield);
            }
            Stage::RetryHeader { entry, .. } => Query::Header(entry.height as u32),
            Stage::Finish => {
                self.stage = Stage::Stopped;
                return Ok(Progress::Complete(Output {
                    update: FullScanResponse {
                        tx_update: std::mem::take(&mut self.update),
                        chain_update: Some(self.checkpoint.clone()),
                        last_active_indices: std::mem::take(&mut self.active),
                    },
                    next: self.next,
                    unused: self.unused,
                    memory: self.memory.clone(),
                }));
            }
            Stage::Stopped => return Err(Error::Stale),
        };
        self.serial = self.serial.checked_add(1).ok_or(Error::Limit)?;
        self.pending = Some(self.serial);
        Ok(Progress::Read(Request {
            owner: self.owner.clone(),
            serial: self.serial,
            query,
        }))
    }
    fn agree(&mut self, hash: BlockHash) -> Result<(), Error> {
        let block = self.checkpoint.block_id();
        if !self.memory.charge(128) {
            return Err(Error::Limit);
        }
        self.latest.insert(block.height, hash);
        if hash == block.hash {
            self.checkpoint = self
                .checkpoint
                .clone()
                .extend(
                    self.latest
                        .iter()
                        .filter(|(h, _)| **h > block.height)
                        .map(|(&height, &hash)| BlockId { height, hash }),
                )
                .map_err(|_| Error::Validation)?;
            self.stage = Stage::Histories;
        } else {
            self.checkpoint = self
                .checkpoint
                .clone()
                .into_iter()
                .nth(1)
                .ok_or(Error::Validation)?;
        }
        Ok(())
    }
    pub fn accept(&mut self, request: Request, reply: Reply, now: Moment) -> Result<(), Error> {
        self.check(now)?;
        if !Arc::ptr_eq(&request.owner, &self.owner) || self.pending != Some(request.serial) {
            self.cancel();
            return Err(Error::Binding);
        }
        self.pending = None;
        let result = self.apply(reply);
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn apply(&mut self, reply: Reply) -> Result<(), Error> {
        let stage = std::mem::replace(&mut self.stage, Stage::Stopped);
        self.stage = match (stage, reply) {
            (Stage::Tip, Reply::Tip { height, header }) => {
                if height < self.checkpoint.height() {
                    return Err(Error::Validation);
                }
                Stage::Suffix { height, header }
            }
            (Stage::Suffix { height, header }, Reply::Headers(headers)) => {
                let start = height.saturating_sub(SUFFIX - 1);
                if headers.len() != (height - start + 1) as usize
                    || headers.last().map(Header::block_hash) != Some(header.block_hash())
                    || headers
                        .windows(2)
                        .any(|p| p[1].prev_blockhash != p[0].block_hash())
                {
                    return Err(Error::Validation);
                }
                self.latest
                    .extend((start..).zip(headers.iter().map(Header::block_hash)));
                Stage::Agreement
            }
            (Stage::Agreement, Reply::Header(header)) => {
                self.stage = Stage::Agreement;
                self.agree(header.block_hash())?;
                return Ok(());
            }
            (Stage::Histories, Reply::Histories(histories)) => {
                if histories.len() != self.scripts.len()
                    || histories.iter().any(|h| h.len() > MAX_HISTORY)
                {
                    return Err(Error::Validation);
                }
                let count: usize = histories.iter().map(Vec::len).sum();
                let expected: usize = self.scripts.iter().map(|s| s.1.expected_txids.len()).sum();
                if !self.memory.charge((count + expected).saturating_mul(512)) {
                    return Err(Error::Limit);
                }
                self.histories = histories.into();
                Stage::ApplyHistory
            }

            (Stage::Transaction(entry), Reply::Transaction(tx)) => {
                if tx.compute_txid() != entry.txid {
                    return Err(Error::Txid);
                }
                self.update.txs.push(tx);
                if entry.height > 0 {
                    self.anchors.push_back(entry);
                    Stage::Entries
                } else {
                    self.update.seen_ats.insert((entry.txid, self.start_time));
                    Stage::Entries
                }
            }
            (Stage::AnchorHeaders { entries, missing }, Reply::Headers(headers)) => {
                if missing.len() != headers.len() {
                    return Err(Error::Validation);
                }
                self.headers.extend(missing.into_iter().zip(headers));
                Stage::AnchorProofs(entries)
            }
            (Stage::AnchorProofs(entries), Reply::Proofs(proofs)) => {
                if entries.len() != proofs.len() {
                    return Err(Error::Validation);
                }
                self.proofs.extend(entries.into_iter().zip(proofs));
                Stage::VerifyAnchors
            }
            (Stage::RetryHeader { entry, proof }, Reply::Header(header)) => {
                self.anchor(&entry, header, &proof)?;
                self.headers.insert(entry.height as u32, header);
                Stage::VerifyAnchors
            }
            _ => return Err(Error::Binding),
        };
        Ok(())
    }
    fn apply_history(&mut self) -> Result<(), Error> {
        let history = self.histories.pop_front().ok_or(Error::Binding)?;
        let ((keychain, index), script) =
            self.scripts.get(self.script_cursor).ok_or(Error::Binding)?;
        let observed = history.iter().map(|e| e.txid).collect::<HashSet<_>>();
        if observed.len() != history.len()
            || history
                .iter()
                .any(|e| e.height < -1 || i64::from(e.height) > i64::from(self.checkpoint.height()))
        {
            return Err(Error::Validation);
        }
        self.next = index + 1;
        if history.is_empty() {
            self.unused = self.unused.saturating_add(1);
        } else {
            self.unused = 0;
            self.active.insert(keychain.clone(), *index);
        }
        self.update.evicted_ats.extend(
            script
                .expected_txids
                .difference(&observed)
                .map(|&id| (id, self.start_time)),
        );
        self.entries.extend(history);
        self.script_cursor += 1;
        if self.unused >= self.stop_gap || self.script_cursor == self.scripts.len() {
            self.histories.clear();
            self.stage = Stage::Entries;
        }
        Ok(())
    }
    fn anchor(
        &mut self,
        entry: &HistoryEntry,
        header: Header,
        proof: &serde_json::Value,
    ) -> Result<(), Error> {
        let height = entry.height as u32;
        Command::Merkle {
            txid: entry.txid,
            height,
            root: header.merkle_root,
        }
        .validate(proof, None, &self.memory)?;
        let hash = header.block_hash();
        if self
            .latest
            .get(&height)
            .is_some_and(|expected| *expected != hash)
        {
            return Err(Error::Validation);
        }
        self.update.anchors.insert((
            ConfirmationBlockTime {
                block_id: BlockId { height, hash },
                confirmation_time: u64::from(header.time),
            },
            entry.txid,
        ));
        if self.checkpoint.get(height).is_none() {
            self.checkpoint = self.checkpoint.clone().insert(BlockId { height, hash });
        }
        Ok(())
    }
}
