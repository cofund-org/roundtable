//! Native compatibility driver for the shared exact-input reader. Command
//! acquisition owns this loop on its retained worker; this adapter does not
//! pretend that ElectrumApi is asynchronous or available in the browser.
use super::*;
use roundtable::runtime::{payment_chain as core, NativeClock};
use roundtable_core::transport::authority::AdmissionGate;

/// Hold back the page's final coherence read while its rows consume the shared
/// budget. Returning the unused reservation never renews the absolute deadline.
pub(super) struct FinalTipBudget<'a>(Option<&'a Cell<usize>>);
impl<'a> FinalTipBudget<'a> {
    pub(super) fn scripted() -> Self {
        Self(None)
    }
    pub(super) fn reserve(remaining: &'a Cell<usize>) -> Option<Self> {
        remaining.set(remaining.get().checked_sub(1)?);
        Some(Self(Some(remaining)))
    }
}
impl Drop for FinalTipBudget<'_> {
    fn drop(&mut self) {
        if let Some(remaining) = self.0 {
            remaining.set(remaining.get() + 1);
        }
    }
}

/// How many reads one approval may take while blocks keep arriving under it.
const TIP_MOVES: usize = 3;

pub(super) struct Acquired {
    pub(super) value: core::Output,
    pub(super) observed_at: NativeObservation,
}
impl<C: ElectrumApi> ElectrumChain<'_, C> {
    pub(super) fn acquire_payment_chain(
        &self,
        purpose: core::Purpose,
        txid: Txid,
        inputs: &[OutPoint],
    ) -> Option<Acquired> {
        self.read_payment_chain(purpose, txid, inputs).ok()
    }
    /// One coherent read, taken again when a block arrived while it was being taken.
    ///
    /// A read opens and closes on the chain tip, and a tip that moved in between ends it
    /// with nothing to show: what it gathered straddles two chains. That says nothing
    /// against the payment, and on a chain with a block every thirty seconds it happens
    /// to a few reads in a hundred. Each further read is whole and new, with its own
    /// observation age; none is stitched to the one before. They share this reader's
    /// request budget and its original deadline, so the wait is no longer than the
    /// caller already allowed. Any other ending is returned as it is.
    pub(super) fn acquire_approval_chain(
        &self,
        txid: Txid,
        inputs: &[OutPoint],
    ) -> Option<Acquired> {
        for _ in 0..TIP_MOVES {
            match self.read_payment_chain(core::Purpose::Approval, txid, inputs) {
                Err(core::Error::Changed) => (),
                result => return result.ok(),
            }
        }
        None
    }
    fn read_payment_chain(
        &self,
        purpose: core::Purpose,
        txid: Txid,
        inputs: &[OutPoint],
    ) -> Result<Acquired, core::Error> {
        use core::Error::{Bounds, Unavailable};
        if inputs.len() > core::MAX_INPUTS {
            return Err(Bounds);
        }
        let mut clock = NativeClock::new().map_err(|_| Unavailable)?;
        let until = clock.deadline_at(self.deadline).map_err(|_| Unavailable)?;
        let memory = crate::wallet::electrum_memory::MemoryGuard::new();
        let inputs: Vec<_> = inputs
            .iter()
            .map(|outpoint| core::Input {
                outpoint: *outpoint,
                output: self.wallet.resolve(outpoint).map(|input| input.txout),
            })
            .collect();
        let shape = Shape::of(&purpose);
        let coins: Vec<_> = inputs
            .iter()
            .map(|input| {
                (
                    input.outpoint,
                    input.output.as_ref().map(|o| o.script_pubkey.clone()),
                )
            })
            .collect();
        // The real lease retains and checks its original ExecutionToken at
        // every RPC. Its caller also checks the connection epoch and parent at
        // handoff/private entry. This local gate belongs only to this reader.
        let mut acquisition = core::Acquisition::new(
            txid,
            inputs,
            purpose,
            until,
            self.remaining_requests.get().min(core::MAX_REQUESTS),
            AdmissionGate::new(),
            memory.shared(),
        )
        .map_err(|_| Unavailable)?;
        let mut observed_at = None;
        let mut now = || {
            clock
                .sample()
                .map(|at| at.monotonic)
                .map_err(|_| Unavailable)
        };
        // What this stretch between two tips has already been told, and what it
        // is still expected to ask. See `Ask`.
        let mut tips = 0usize;
        let mut held: BTreeMap<Ask, (NativeObservation, Answer)> = BTreeMap::new();
        let mut expected: Vec<Ask> = Vec::new();
        let mut together = may_ask_together();
        // A write the server would not answer whole is not tried again in this reading.
        let mut refused = false;
        loop {
            match acquisition.advance(now()?)? {
                core::Progress::Yield => (),
                core::Progress::Read(request) => {
                    let reply_memory = roundtable_core::transport::memory::MemoryGuard::new_in(
                        memory.shared_budget(),
                    );
                    let reply = match Ask::of(request.query()) {
                        // The tip and a block header go alone, as they always have.
                        None => {
                            let tip = matches!(request.query(), core::Query::Tip);
                            if tip {
                                // Nothing told before a tip is carried past it.
                                held.clear();
                                expected.clear();
                                together = may_ask_together() && !refused;
                            }
                            self.take_request().ok_or(Bounds)?;
                            count_write();
                            // Age begins before I/O, so a delayed reply or scheduling
                            // gap cannot make older chain evidence appear newly acquired.
                            observed_at = Some(NativeObservation::now().map_err(|_| Unavailable)?);
                            let reply = self.payment_chain_reply(request.query(), &reply_memory);
                            if tip && reply.is_ok() {
                                tips += 1;
                                expected = shape.expected(tips, &coins);
                            }
                            reply
                        }
                        Some(ask) => {
                            if together && !held.contains_key(&ask) {
                                // Not told yet: send it with what else this stretch
                                // is expected to ask, in one write.
                                let mut asks = vec![ask.clone()];
                                for other in expected.drain(..) {
                                    if !held.contains_key(&other) && !asks.contains(&other) {
                                        asks.push(other);
                                    }
                                }
                                expected = asks.split_off(asks.len().min(TOGETHER));
                                if asks.len() > 1 {
                                    match self.ask_together(&asks) {
                                        Some((at, answers)) => {
                                            for (ask, answer) in asks.into_iter().zip(answers) {
                                                held.insert(ask, (at.clone(), answer));
                                            }
                                        }
                                        // Refused, failed or out of budget: the rest
                                        // of this reading goes one at a time, and each
                                        // question gets its own outcome as before.
                                        None => {
                                            together = false;
                                            refused = true;
                                        }
                                    }
                                }
                            }
                            match held.get(&ask) {
                                Some((at, answer)) => {
                                    // Its age is its write's. (What a reading returns
                                    // is its closing tip's age, as before: every
                                    // reading ends on a tip.)
                                    observed_at = Some(at.clone());
                                    answer.clone().reply(&reply_memory)
                                }
                                None => {
                                    self.take_request().ok_or(Bounds)?;
                                    count_write();
                                    observed_at =
                                        Some(NativeObservation::now().map_err(|_| Unavailable)?);
                                    self.payment_chain_reply(request.query(), &reply_memory)
                                }
                            }
                        }
                    };
                    // A history names the transactions the reading asks for next.
                    if let Ok(core::Reply::History(rows)) = &reply {
                        for row in rows.iter().take(EXPECTED) {
                            let next = Ask::Transaction(row.txid);
                            if expected.len() < EXPECTED
                                && !held.contains_key(&next)
                                && !expected.contains(&next)
                            {
                                expected.push(next);
                            }
                        }
                    }
                    acquisition.accept(request, reply, now()?)?;
                }
                core::Progress::Complete(value) => {
                    return Ok(Acquired {
                        value,
                        observed_at: observed_at.ok_or(Unavailable)?,
                    })
                }
            }
        }
    }
    /// Several questions in one write, each with its own answer, or nothing.
    ///
    /// Nothing when the budget is too near its end to spend on answers the
    /// reading may not use, or when the server refused any one of them (the
    /// transport fails the whole write on one refusal). The caller then asks
    /// one at a time, so a refusal still falls on the one question it belongs
    /// to. An answer of the wrong shape ends the connection in the transport,
    /// as it does for a question asked alone.
    fn ask_together(&self, asks: &[Ask]) -> Option<(NativeObservation, Vec<Answer>)> {
        if self.deadline.remaining().is_err()
            || self.remaining_requests.get() < asks.len().saturating_add(SPARE)
        {
            return None;
        }
        // Every request sent is counted, used or not.
        self.remaining_requests
            .set(self.remaining_requests.get() - asks.len());
        count_write();
        let at = NativeObservation::now().ok()?;
        let mut batch = electrum_client::Batch::default();
        for ask in asks {
            match ask {
                Ask::History(script) => batch.script_get_history(script),
                Ask::Unspent(script) => batch.script_list_unspent(script),
                Ask::Transaction(txid) => batch.transaction_get(txid),
            }
        }
        let values = self.rpc("batch", || self.client.batch_call(&batch))?;
        if values.len() != asks.len() {
            return None;
        }
        let answers = asks
            .iter()
            .zip(values)
            .map(|(ask, value)| {
                Some(match ask {
                    Ask::History(_) => Answer::History(serde_json::from_value(value).ok()?),
                    Ask::Unspent(_) => Answer::Unspent(serde_json::from_value(value).ok()?),
                    // The reading checks the transaction against the id it asked for.
                    Ask::Transaction(_) => Answer::Transaction(Arc::new(
                        bitcoin::consensus::encode::deserialize_hex(value.as_str()?).ok()?,
                    )),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some((at, answers))
    }
    fn payment_chain_reply(
        &self,
        query: &core::Query,
        memory: &roundtable_core::transport::memory::MemoryGuard,
    ) -> Result<core::Reply, core::Error> {
        use core::Error::{Bounds, Unavailable};
        match query {
            core::Query::Tip => {
                let tip = self
                    .rpc("blockchain.headers.subscribe", || {
                        self.client.block_headers_subscribe()
                    })
                    .ok_or(Unavailable)?;
                Ok(core::Reply::Tip(core::Tip {
                    height: tip.height.try_into().map_err(|_| Bounds)?,
                    hash: tip.header.block_hash(),
                }))
            }
            core::Query::History(script) => Answer::History(
                self.rpc("blockchain.scripthash.get_history", || {
                    self.client.script_get_history(script)
                })
                .ok_or(Unavailable)?,
            )
            .reply(memory),
            core::Query::Transaction(txid) => Answer::Transaction(Arc::new(
                self.rpc("blockchain.transaction.get", || {
                    self.client.transaction_get(txid)
                })
                .ok_or(Unavailable)?,
            ))
            .reply(memory),
            core::Query::Header(height) => Ok(core::Reply::Header(
                self.rpc("blockchain.block.header", || {
                    self.client.block_header(*height as usize)
                })
                .ok_or(Unavailable)?
                .block_hash(),
            )),
            core::Query::Unspent(script) => Answer::Unspent(
                self.rpc("blockchain.scripthash.listunspent", || {
                    self.client.script_list_unspent(script)
                })
                .ok_or(Unavailable)?,
            )
            .reply(memory),
        }
    }
}

/// Off outside tests until it has been measured on a table in good order
/// (docs/roundtable/CHAIN_READING_TOGETHER_DESIGN_2026-11-30.md, "Built").

const ASK_TOGETHER: bool = false;
fn may_ask_together() -> bool {
    ASK_TOGETHER
}
fn count_write() {}

/// Most questions one write carries.
const TOGETHER: usize = 16;
/// Requests kept back for the questions that still go one at a time. With fewer
/// left than a write and this, questions go one at a time, as they used to.
const SPARE: usize = 16;
/// Most questions remembered as still to come.
const EXPECTED: usize = 64;

/// A question whose answer may be fetched ahead of the reading asking it.
///
/// A reading (`core::Acquisition`) asks one question at a time and waits for
/// each answer. It opens and closes on the chain tip, and what it is told in
/// between must have been asked after the opening tip arrived and have arrived
/// before the closing tip is asked for. Within one such stretch the order of
/// its questions carries no meaning: it keeps what it is told and decides from
/// all of it. So when the reading asks a question this driver has not put yet,
/// the driver sends it together with the others the stretch is expected to
/// ask, and hands each answer over when the reading asks for it.
///
/// The tip is never sent with anything, and nothing told before a tip is kept
/// past it. A block header is asked alone, when the reading asks.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Ask {
    History(bitcoin::ScriptBuf),
    Unspent(bitcoin::ScriptBuf),
    Transaction(Txid),
}
impl Ask {
    fn of(query: &core::Query) -> Option<Self> {
        match query {
            core::Query::History(script) => Some(Self::History(script.clone())),
            core::Query::Unspent(script) => Some(Self::Unspent(script.clone())),
            core::Query::Transaction(txid) => Some(Self::Transaction(*txid)),
            core::Query::Tip | core::Query::Header(_) => None,
        }
    }
}

/// An answer as the server gave it, before the reading's limits and memory
/// charges, which are applied when it is handed over (`reply`), exactly as for
/// an answer fetched alone.
#[derive(Clone)]
enum Answer {
    History(Vec<electrum_client::GetHistoryRes>),
    Unspent(Vec<electrum_client::ListUnspentRes>),
    Transaction(Arc<Transaction>),
}
impl Answer {
    fn reply(
        self,
        memory: &roundtable_core::transport::memory::MemoryGuard,
    ) -> Result<core::Reply, core::Error> {
        use core::Error::{Bounds, Unavailable};
        Ok(match self {
            Self::History(rows) => {
                if rows.len() > core::MAX_HISTORY {
                    return Err(Unavailable);
                }
                if !memory.charge(rows.len().saturating_mul(128)) {
                    return Err(Bounds);
                }
                core::Reply::History(
                    rows.into_iter()
                        .map(|row| {
                            Ok(core::History {
                                txid: row.tx_hash,
                                height: row.height.try_into().map_err(|_| Bounds)?,
                            })
                        })
                        .collect::<Result<Vec<_>, core::Error>>()?,
                )
            }
            Self::Transaction(tx) => {
                if !memory.charge(tx.total_size().saturating_mul(8).saturating_add(128)) {
                    return Err(Bounds);
                }
                core::Reply::Transaction(tx)
            }
            Self::Unspent(coins) => {
                if coins.len() > core::MAX_UNSPENT
                    || !memory.charge(coins.len().saturating_mul(128))
                {
                    return Err(Bounds);
                }
                core::Reply::Unspent(
                    coins
                        .into_iter()
                        .map(|coin| {
                            Ok(core::Coin {
                                outpoint: OutPoint::new(
                                    coin.tx_hash,
                                    coin.tx_pos.try_into().map_err(|_| Bounds)?,
                                ),
                                value: coin.value,
                                height: coin.height.try_into().map_err(|_| Bounds)?,
                            })
                        })
                        .collect::<Result<Vec<_>, core::Error>>()?,
                )
            }
        })
    }
}

/// Which questions a reading of each purpose asks after each of its tips.
#[derive(Clone, Copy)]
enum Shape {
    /// Tip, each coin's spenders, tip.
    Look,
    /// Tip, each coin's parent and presence, tip.
    Coins,
    /// A look, then the coins, with a tip before, between and after.
    LookThenCoins,
    /// Tip, each coin's parent, tip.
    Parents,
}
impl Shape {
    fn of(purpose: &core::Purpose) -> Self {
        match purpose {
            core::Purpose::Observe => Self::Look,
            core::Purpose::Actionable => Self::Coins,
            core::Purpose::Approval => Self::LookThenCoins,
            core::Purpose::Submission(_) => Self::Parents,
        }
    }
    /// What the stretch after the `tips`th tip is expected to ask. A guess: a
    /// question left out is asked when the reading asks it, and an answer the
    /// reading never asks for is dropped at the next tip.
    fn expected(self, tips: usize, coins: &[(OutPoint, Option<bitcoin::ScriptBuf>)]) -> Vec<Ask> {
        let look = matches!((self, tips), (Self::Look, 1) | (Self::LookThenCoins, 1));
        let present = matches!((self, tips), (Self::Coins, 1) | (Self::LookThenCoins, 2));
        let parents = matches!((self, tips), (Self::Parents, 1));
        let mut asks = Vec::new();
        for (outpoint, script) in coins {
            let Some(script) = script else { continue };
            let mut wanted = Vec::new();
            if look {
                wanted.push(Ask::History(script.clone()));
                wanted.push(Ask::Unspent(script.clone()));
            }
            if look || present || parents {
                wanted.push(Ask::Transaction(outpoint.txid));
            }
            if present {
                wanted.push(Ask::Unspent(script.clone()));
            }
            for ask in wanted {
                if asks.len() < EXPECTED && !asks.contains(&ask) {
                    asks.push(ask);
                }
            }
        }
        asks
    }
}
