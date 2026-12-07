//! Resumable exact-input acquisition. The host supplies attributed backend replies,
//! current time, and live admission. No sockets, wallet access, or signing occurs
//! here. This preserves the native trusted-backend model; it is not SPV validation.
use super::{
    authority::AdmissionGate,
    time::{Deadline, Moment},
};
use crate::chain::{
    input_facts_allow_signed_submission, ChainSnapshot, InputChainObservation, InputChainState,
};
use bitcoin::{BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use crate::transport::memory::MemoryGuard;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

pub const MAX_REQUESTS: usize = 256;
pub const MAX_INPUTS: usize = 4096;
pub const MAX_HISTORY: usize = 2000;
pub const MAX_RETAINED_BYTES: usize = 32 * 1024 * 1024;
/// A bounded transient list, in addition to the host's encoded/decoded budgets.
pub const MAX_UNSPENT: usize = MAX_RETAINED_BYTES / 128;
pub const MAX_AGE: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Unavailable,
    Stale,
    Changed,
    Binding,
    Bounds,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tip {
    pub height: u32,
    pub hash: BlockHash,
}
/// Local wallet evidence, never a peer's description of an input.
pub struct Input {
    pub outpoint: OutPoint,
    pub output: Option<TxOut>,
}
#[derive(Clone, Copy, Debug)]
pub struct History {
    pub txid: Txid,
    pub height: i64,
}
#[derive(Clone, Copy, Debug)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub value: u64,
    pub height: u32,
}

pub enum Purpose {
    Observe,
    Actionable,
    /// Observe spenders, then independently validate every parent and unspent coin.
    Approval,
    /// Already signed submission can tolerate an independently observed mempool
    /// competitor. It never grants unspent-input or signing authority.
    Submission(Vec<InputChainObservation>),
}
pub enum Query {
    Tip,
    History(ScriptBuf),
    Transaction(Txid),
    Header(u32),
    Unspent(ScriptBuf),
}
/// Hosts account for decoded replies until acceptance. Retained history and
/// transaction caches get a separate reservation before the host releases its own.
pub enum Reply {
    Tip(Tip),
    History(Vec<History>),
    Transaction(Arc<Transaction>),
    Header(BlockHash),
    Unspent(Vec<Coin>),
}
/// Move-only handle bound to one live acquisition and one exact request.
pub struct Request {
    owner: Arc<()>,
    serial: usize,
    query: Query,
}
impl Request {
    pub fn query(&self) -> &Query {
        &self.query
    }
}
pub enum Progress {
    Read(Request),
    Yield,
    Complete(Output),
}
pub struct Output {
    pub tip: Tip,
    pub observation: Option<ChainSnapshot>,
    pub facts: Vec<InputChainObservation>,
    pub actionable: bool,
    pub submittable: bool,
    freshness: Deadline,
    /// Follow the facts through the consuming commit or display cache.
    pub memory: MemoryGuard,
}
impl Output {
    /// Does not replace the host's operation deadline, owner, connection epoch,
    /// or final private-entry checks. Clocks must be sampled after every wait.
    pub fn fresh(&self, now: Moment) -> Result<(), Error> {
        self.freshness.check(now).map_err(|_| Error::Stale)
    }
}

#[derive(Clone, Copy)]
enum Stage {
    Begin,
    Input,
    History,
    Entries,
    Transaction(Txid),
    Header(u32),
    Unspent,
    Observed,
    ParentInput,
    Parent,
    Available,
    Coinbase,
    Final,
    Finish,
    Stopped,
}
pub struct Acquisition {
    owner: Arc<()>,
    authority: AdmissionGate,
    until: Deadline,
    memory: MemoryGuard,
    bytes: usize,
    limit: usize,
    serial: usize,
    pending: Option<usize>,
    stage: Stage,
    purpose: Purpose,
    txid: Txid,
    inputs: Vec<Input>,
    index: usize,
    row: usize,
    state: InputChainState,
    coinbase: bool,
    allowed: bool,
    tip: Option<Tip>,
    facts: Vec<InputChainObservation>,
    observation: Option<ChainSnapshot>,
    completed_at: Option<Moment>,
    histories: BTreeMap<ScriptBuf, Vec<History>>,
    transactions: BTreeMap<Txid, Arc<Transaction>>,
    blocks: BTreeMap<u32, BlockHash>,
}
impl Acquisition {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        txid: Txid,
        inputs: Vec<Input>,
        purpose: Purpose,
        until: Deadline,
        request_limit: usize,
        authority: AdmissionGate,
        memory: MemoryGuard,
    ) -> Result<Self, Error> {
        if inputs.len() > MAX_INPUTS
            || request_limit == 0
            || request_limit > MAX_REQUESTS
            || inputs
                .iter()
                .map(|i| i.outpoint)
                .collect::<BTreeSet<_>>()
                .len()
                != inputs.len()
        {
            return Err(Error::Bounds);
        }
        let allowed = !inputs.is_empty()
            && match &purpose {
                Purpose::Submission(facts) => input_facts_allow_signed_submission(
                    &txid,
                    &inputs.iter().map(|i| i.outpoint).collect::<Vec<_>>(),
                    facts,
                ),
                _ => true,
            };
        let capacity = inputs.capacity().checked_mul(256).ok_or(Error::Bounds)?;
        let mut bytes = inputs
            .iter()
            .try_fold(
                capacity.checked_add(1024).ok_or(Error::Bounds)?,
                |n, input| {
                    n.checked_add(
                        input
                            .output
                            .as_ref()
                            .map_or(0, |o| o.script_pubkey.len())
                            .checked_mul(4)?,
                    )
                },
            )
            .ok_or(Error::Bounds)?;
        if let Purpose::Submission(facts) = &purpose {
            if facts.len() > MAX_INPUTS {
                return Err(Error::Bounds);
            }
            bytes = bytes
                .checked_add(facts.capacity().checked_mul(256).ok_or(Error::Bounds)?)
                .ok_or(Error::Bounds)?;
        }
        let mut result = Self {
            owner: Arc::new(()),
            authority,
            until,
            memory,
            bytes: 0,
            limit: request_limit,
            serial: 0,
            pending: None,
            stage: Stage::Begin,
            purpose,
            txid,
            inputs,
            index: 0,
            row: 0,
            state: InputChainState::Unknown,
            coinbase: false,
            allowed,
            tip: None,
            facts: Vec::new(),
            observation: None,
            completed_at: None,
            histories: BTreeMap::new(),
            transactions: BTreeMap::new(),
            blocks: BTreeMap::new(),
        };
        result.charge(bytes)?;
        Ok(result)
    }
    fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        let next = self
            .bytes
            .checked_add(bytes)
            .filter(|n| *n <= MAX_RETAINED_BYTES)
            .ok_or(Error::Bounds)?;
        if !self.memory.charge(bytes) {
            return Err(Error::Bounds);
        }
        self.bytes = next;
        Ok(())
    }
    fn check(&self, now: Moment) -> Result<(), Error> {
        if !self.authority.is_current() || matches!(self.stage, Stage::Stopped) {
            return Err(Error::Stale);
        }
        self.until.check(now).map_err(|_| Error::Stale)
    }
    pub fn cancel(&mut self) {
        self.stage = Stage::Stopped;
        self.pending = None;
    }
    pub fn requests_issued(&self) -> usize {
        self.serial
    }
    pub fn advance(&mut self, now: Moment) -> Result<Progress, Error> {
        let result = self.advance_inner(now);
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn advance_inner(&mut self, now: Moment) -> Result<Progress, Error> {
        self.check(now)?;
        if self.pending.is_some() {
            return Ok(Progress::Yield);
        }
        let query = match self.stage {
            Stage::Begin | Stage::Observed | Stage::Final => Query::Tip,
            Stage::Input => {
                if self.index == self.inputs.len() {
                    self.stage = Stage::Observed;
                } else if self.inputs[self.index].output.is_none() {
                    self.finish_input(InputChainState::Unknown);
                } else if self.histories.contains_key(&self.output()?.script_pubkey) {
                    self.stage = Stage::Entries;
                } else {
                    self.stage = Stage::History;
                }
                return Ok(Progress::Yield);
            }
            Stage::History | Stage::Coinbase => {
                Query::History(self.output()?.script_pubkey.clone())
            }
            Stage::Entries => {
                self.entry()?;
                return Ok(Progress::Yield);
            }
            Stage::Transaction(id) => Query::Transaction(id),
            Stage::Header(height) => Query::Header(height),
            Stage::Unspent | Stage::Available => {
                Query::Unspent(self.output()?.script_pubkey.clone())
            }
            Stage::ParentInput => {
                self.stage = if !self.allowed || self.index == self.inputs.len() {
                    Stage::Final
                } else {
                    Stage::Parent
                };
                return Ok(Progress::Yield);
            }
            Stage::Parent => {
                self.output()?;
                Query::Transaction(self.inputs[self.index].outpoint.txid)
            }
            Stage::Finish => {
                let memory = MemoryGuard::new_in(self.memory.budget());
                if !memory.charge(self.facts.len().saturating_mul(256).saturating_add(512)) {
                    return Err(Error::Bounds);
                }
                let result = Output {
                    tip: self.tip.ok_or(Error::Binding)?,
                    observation: self.observation,
                    facts: std::mem::take(&mut self.facts),
                    actionable: self.allowed
                        && matches!(self.purpose, Purpose::Actionable | Purpose::Approval),
                    submittable: self.allowed && matches!(self.purpose, Purpose::Submission(_)),
                    freshness: Deadline::after(self.completed_at.ok_or(Error::Binding)?, MAX_AGE)
                        .map_err(|_| Error::Stale)?,
                    memory,
                };
                result.fresh(now)?;
                self.cancel();
                return Ok(Progress::Complete(result));
            }
            Stage::Stopped => return Err(Error::Stale),
        };
        if self.serial == self.limit {
            return Err(Error::Bounds);
        }
        self.serial += 1;
        self.pending = Some(self.serial);
        Ok(Progress::Read(Request {
            owner: self.owner.clone(),
            serial: self.serial,
            query,
        }))
    }
    fn output(&self) -> Result<&TxOut, Error> {
        self.inputs
            .get(self.index)
            .and_then(|i| i.output.as_ref())
            .ok_or(Error::Unavailable)
    }
    fn finish_input(&mut self, state: InputChainState) {
        self.facts.push(InputChainObservation {
            outpoint: self.inputs[self.index].outpoint,
            state,
        });
        self.index += 1;
        self.row = 0;
        self.state = InputChainState::Unknown;
        self.stage = Stage::Input;
    }
    /// One bounded history row per turn, including when all replies are cached.
    fn entry(&mut self) -> Result<(), Error> {
        let history = self
            .histories
            .get(&self.output()?.script_pubkey)
            .ok_or(Error::Binding)?;
        let Some(entry) = history.get(self.row).copied() else {
            if matches!(self.state, InputChainState::Spent { .. }) {
                self.finish_input(self.state);
            } else {
                self.stage = Stage::Unspent;
            }
            return Ok(());
        };
        let Some(tx) = self.transactions.get(&entry.txid) else {
            self.stage = Stage::Transaction(entry.txid);
            return Ok(());
        };
        if !tx
            .input
            .iter()
            .any(|i| i.previous_output == self.inputs[self.index].outpoint)
        {
            self.row += 1;
            return Ok(());
        }
        let (confirmations, block) = if entry.height > 0 {
            let depth = u32::try_from(entry.height).ok().and_then(|height| {
                self.tip?
                    .height
                    .checked_sub(height)?
                    .checked_add(1)
                    .map(|depth| (height, depth))
            });
            let Some((height, depth)) = depth else {
                self.finish_input(InputChainState::Unknown);
                return Ok(());
            };
            let Some(block) = self.blocks.get(&height) else {
                self.stage = Stage::Header(height);
                return Ok(());
            };
            (depth, Some(*block))
        } else {
            (0, None)
        };
        let state = InputChainState::Spent {
            txid: entry.txid,
            confirmations,
            block,
        };
        if matches!(self.state, InputChainState::Spent { .. }) && self.state != state {
            self.finish_input(InputChainState::Unknown);
        } else {
            self.state = state;
            self.row += 1;
        }
        Ok(())
    }
    pub fn accept(
        &mut self,
        request: Request,
        reply: Result<Reply, Error>,
        now: Moment,
    ) -> Result<(), Error> {
        let result = self.accept_inner(request, reply, now);
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn accept_inner(
        &mut self,
        request: Request,
        reply: Result<Reply, Error>,
        now: Moment,
    ) -> Result<(), Error> {
        self.check(now)?;
        if !Arc::ptr_eq(&request.owner, &self.owner) || self.pending != Some(request.serial) {
            return Err(Error::Binding);
        }
        self.pending = None;
        if matches!(&reply, Ok(Reply::Unspent(coins)) if coins.len() > MAX_UNSPENT) {
            return Err(Error::Bounds);
        }
        if matches!(reply, Err(Error::Unavailable))
            && matches!(
                self.stage,
                Stage::History | Stage::Transaction(_) | Stage::Header(_) | Stage::Unspent
            )
        {
            self.finish_input(InputChainState::Unknown);
            return Ok(());
        }
        match (self.stage, reply?) {
            (Stage::Begin, Reply::Tip(tip)) => {
                self.tip = Some(tip);
                self.stage = if matches!(self.purpose, Purpose::Observe | Purpose::Approval) {
                    Stage::Input
                } else {
                    Stage::ParentInput
                };
            }
            (Stage::Observed, Reply::Tip(tip)) => {
                if self.tip != Some(tip) {
                    return Err(Error::Changed);
                }
                let spender = self
                    .facts
                    .iter()
                    .filter_map(|f| match f.state {
                        InputChainState::Spent {
                            txid,
                            confirmations,
                            ..
                        } => Some((confirmations, txid)),
                        _ => None,
                    })
                    .max();
                self.observation = Some(ChainSnapshot {
                    tip_height: tip.height,
                    confirmations: self
                        .facts
                        .iter()
                        .filter_map(|f| match f.state {
                            InputChainState::Spent {
                                txid,
                                confirmations,
                                ..
                            } if txid == self.txid => Some(confirmations),
                            _ => None,
                        })
                        .max()
                        .unwrap_or(0),
                    spender: spender.map(|(_, id)| id),
                    spender_confirmations: spender.map(|(depth, _)| depth),
                    is_fresh: true,
                });
                self.index = 0;
                self.stage = if matches!(self.purpose, Purpose::Approval) {
                    Stage::ParentInput
                } else {
                    self.completed_at = Some(now);
                    Stage::Finish
                };
            }
            (Stage::Final, Reply::Tip(tip)) => {
                if self.tip != Some(tip) {
                    return Err(Error::Changed);
                }
                self.completed_at = Some(now);
                self.stage = Stage::Finish;
            }
            (Stage::History, Reply::History(history)) => {
                if history.len() > MAX_HISTORY {
                    self.finish_input(InputChainState::Unknown);
                } else {
                    self.charge(history.capacity().saturating_mul(64).saturating_add(128))?;
                    self.histories
                        .insert(self.output()?.script_pubkey.clone(), history);
                    self.stage = Stage::Entries;
                }
            }
            (Stage::Transaction(id), Reply::Transaction(tx)) => {
                if tx.compute_txid() != id {
                    self.finish_input(InputChainState::Unknown);
                } else {
                    self.charge(tx.total_size().saturating_mul(8).saturating_add(256))?;
                    self.transactions.insert(id, tx);
                    self.stage = Stage::Entries;
                }
            }
            (Stage::Header(height), Reply::Header(hash)) => {
                self.charge(128)?;
                self.blocks.insert(height, hash);
                self.stage = Stage::Entries;
            }
            (Stage::Unspent, Reply::Unspent(coins)) => {
                let input = &self.inputs[self.index];
                let state = if coins.iter().any(|c| {
                    c.outpoint == input.outpoint && c.value == self.output().unwrap().value.to_sat()
                }) {
                    InputChainState::Unspent
                } else {
                    InputChainState::Unknown
                };
                self.finish_input(state);
            }
            (Stage::Parent, Reply::Transaction(parent)) => {
                let input = &self.inputs[self.index];
                if parent.compute_txid() != input.outpoint.txid
                    || parent.output.get(input.outpoint.vout as usize) != input.output.as_ref()
                {
                    self.allowed = false;
                    self.stage = Stage::Final;
                } else {
                    self.coinbase = parent.is_coinbase();
                    if matches!(self.purpose, Purpose::Submission(_)) {
                        if self.coinbase {
                            self.stage = Stage::Coinbase;
                        } else {
                            self.index += 1;
                            self.stage = Stage::ParentInput;
                        }
                    } else {
                        self.stage = Stage::Available;
                    }
                }
            }
            (Stage::Available, Reply::Unspent(coins)) => {
                let coin = coins
                    .iter()
                    .find(|c| c.outpoint == self.inputs[self.index].outpoint);
                self.allowed &= coin.is_some_and(|c| {
                    c.value == self.output().unwrap().value.to_sat()
                        && (!self.coinbase || self.mature(c.height))
                });
                self.index += 1;
                self.stage = Stage::ParentInput;
            }
            (Stage::Coinbase, Reply::History(history)) => {
                if history.len() > MAX_HISTORY {
                    return Err(Error::Bounds);
                }
                let mut rows = history
                    .iter()
                    .filter(|r| r.txid == self.inputs[self.index].outpoint.txid);
                self.allowed &= rows
                    .next()
                    .is_some_and(|r| u32::try_from(r.height).ok().is_some_and(|h| self.mature(h)))
                    && rows.next().is_none();
                self.index += 1;
                self.stage = Stage::ParentInput;
            }
            _ => return Err(Error::Binding),
        }
        Ok(())
    }
    fn mature(&self, height: u32) -> bool {
        height != 0
            && self
                .tip
                .and_then(|tip| tip.height.checked_sub(height))
                .and_then(|depth| depth.checked_add(1))
                .is_some_and(|depth| depth >= 100)
    }
}

#[cfg(test)]
mod tests;
