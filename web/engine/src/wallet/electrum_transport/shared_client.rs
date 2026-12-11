//! Native I/O and BDK compatibility over the single portable RPC implementation.
//! The manager still owns one connection per role; interruption never takes the
//! I/O mutex. Returned allocations share the native candidate's reservation.
use super::*;
use crate::electrum::{self as rpc, Command, FeeMode, NoticeKey, Outcome, Protocol};
use bdk_wallet::bitcoin::{block::Header, consensus::serialize, hex::FromHex};
use roundtable::clock::{SystemTime, UNIX_EPOCH};
use roundtable_core::transport::time::{ClockSource, Deadline, Moment, UnixTime};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

pub(super) struct NativeClient {
    control: Arc<Control>,
    state: Mutex<State>,
}
enum Driver {
    /// The browser's own WebSocket, through the worker network bridge.
    Browser(super::browser_socket::Driver),
}
impl Driver {
    fn is_websocket(&self) -> bool {
        match self {
            Self::Browser(_) => true,
        }
    }
    fn at_boundary(&self) -> bool {
        match self {
            Self::Browser(s) => s.at_boundary(),
        }
    }
    fn send(&mut self, wire: &str) -> Result<(), Error> {
        match self {
            Self::Browser(stream) => stream.send(wire),
        }
    }
}
struct State {
    stream: Driver,
    rpc: rpc::Connection,
    framer: rpc::tcp::TcpFramer,
    clock: ClockSource,
    origin: roundtable::elapsed::Instant,
    operation: Option<rpc::OperationToken>,
    generation: Option<u64>,
    calls: usize,
    header: Option<RawHeaderNotification>,
    watched: BTreeSet<rpc::ElectrumScriptHash>,
    watch_revision: u64,
    statuses: BTreeMap<rpc::ElectrumScriptHash, Option<ScriptStatus>>,
}
impl State {
    fn now(&mut self) -> Result<Moment, Error> {
        let (Ok(unix), Ok(elapsed)) = (
            SystemTime::now().duration_since(UNIX_EPOCH),
            self.origin.elapsed(),
        ) else {
            self.clock.invalidate().map_err(|_| invalid("clock"))?;
            return Err(invalid("clock"));
        };
        self.clock
            .sample(UnixTime::from_seconds(unix.as_secs()), elapsed)
            .map(|sample| sample.monotonic)
            .map_err(|_| invalid("clock"))
    }
}
fn invalid(reason: &'static str) -> Error {
    Error::InvalidResponse(Value::String(reason.into()))
}
fn unsupported() -> Error {
    Error::Protocol(json!({"code":-32601}))
}
fn u32_height(height: usize) -> Result<u32, Error> {
    height.try_into().map_err(|_| invalid("height_overflow"))
}
fn header(value: &Value) -> Result<Header, Error> {
    let bytes = <[u8; 80]>::from_hex(value.as_str().ok_or_else(|| invalid("header_shape"))?)
        .map_err(|_| invalid("header_hex"))?;
    Ok(deserialize(&bytes)?)
}
impl NativeClient {
    /// The browser's client: its WebSocket to `url`, which retiring the
    /// connection closes.

    pub(super) fn new_browser(url: &str, control: Arc<Control>, role: Role) -> Result<Self, Error> {
        Self::with_driver(Arc::clone(&control), role, move || {
            let driver = super::browser_socket::Driver::connect(url, Arc::clone(&control))?;
            let _ = control.shutdown.set(driver.closer());
            Ok(Driver::Browser(driver))
        })
    }
    fn with_driver(
        control: Arc<Control>,
        role: Role,
        driver: impl FnOnce() -> Result<Driver, Error>,
    ) -> Result<Self, Error> {
        let memory = control
            .operation
            .lock()?
            .as_ref()
            .ok_or_else(|| invalid("missing_operation"))?
            .memory
            .clone();
        let connection = rpc::Connection::new(
            match role {
                Role::Evidence | Role::ReviewEvidence => rpc::Role::Evidence,
                Role::Bulk => rpc::Role::Bulk,
            },
            memory.shared_budget(),
        )
        .map_err(|error| Self::map_shared(&control, error))?;
        let mut source = [0; 16];
        roundtable::entropy::fill(&mut source).map_err(|_| invalid("clock_entropy"))?;
        let clock = ClockSource::new(source).map_err(|_| invalid("clock_entropy"))?;
        let framer = rpc::tcp::TcpFramer::new(&connection);
        let stream = driver()?;
        let result = Self {
            control,
            state: Mutex::new(State {
                stream,
                rpc: connection,
                framer,
                clock,
                origin: roundtable::elapsed::Instant::now().map_err(|_| invalid("clock"))?,
                operation: None,
                generation: None,
                calls: 0,
                header: None,
                watched: BTreeSet::new(),
                watch_revision: 0,
                statuses: BTreeMap::new(),
            }),
        };
        let _version = result.one(Command::Version)?;

        Ok(result)
    }
    fn map_shared(control: &Control, error: rpc::Error) -> Error {
        if error == rpc::Error::Limit {
            control.limited.store(true, Ordering::Release);
            // Native physical-wire limits are reported before this path. A
            // shared allocation/local admission refusal is not peer backoff.
            control.allocation_limited.store(true, Ordering::Release);
        }
        control.retire();
        match error {
            rpc::Error::Deadline => {
                Error::IOError(io_failure(io::ErrorKind::TimedOut, "Electrum RPC deadline"))
            }
            rpc::Error::Limit => Error::IOError(io_failure(
                io::ErrorKind::InvalidData,
                "Electrum retained-work limit",
            )),
            rpc::Error::Txid => invalid("transaction_id_mismatch"),
            _ => invalid("Electrum shared protocol refused response"),
        }
    }
    fn reserve(&self, count: usize, size: usize) -> Result<(), Error> {
        let bytes = count
            .checked_mul(size)
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(4096))
            .ok_or_else(|| invalid("allocation_bound"))?;
        if self.control.charge(bytes) {
            Ok(())
        } else {
            Err(Self::map_shared(&self.control, rpc::Error::Limit))
        }
    }
    fn memory(&self) -> Result<MemoryGuard, Error> {
        self.control.remaining()?;
        Ok(self
            .control
            .operation
            .lock()?
            .as_ref()
            .ok_or_else(|| invalid("missing_operation"))?
            .memory
            .clone())
    }
    fn start(&self, state: &mut State) -> Result<ExecutionToken, Error> {
        self.control.remaining()?;
        let (token, until, memory) = {
            let operation = self.control.operation.lock()?;
            let op = operation
                .as_ref()
                .ok_or_else(|| invalid("missing_operation"))?;
            (op.token.clone(), op.deadline, op.memory.clone())
        };
        if let Some(generation) = state.generation {
            if generation != token.generation() {
                return Err(invalid("operation_owner_changed"));
            }
        } else {
            let now = state.now()?;
            let left = until
                .remaining()
                .map_err(|_| invalid("operation_expired"))?;
            let deadline = Deadline::after(now, left).map_err(|_| invalid("operation_deadline"))?;
            let operation = state
                .rpc
                .begin_with_memory(token.shared_admission(), deadline, now, memory.shared())
                .map_err(|e| Self::map_shared(&self.control, e))?;
            state.operation = Some(operation);
            state.generation = Some(token.generation());
        }
        Ok(token)
    }
    pub(super) fn finish_operation(&self) -> Result<(), Error> {
        let mut state = self.state.lock()?;
        self.control.remaining()?;
        if state.framer.has_partial() || !state.stream.at_boundary() {
            self.control.retire();
            return Err(invalid("partial_stream_at_release"));
        }
        if let Some(operation) = state.operation.take() {
            let now = state.now()?;
            state
                .rpc
                .finish(&operation, now)
                .map_err(|e| Self::map_shared(&self.control, e))?;
        }
        state.generation = None;
        Ok(())
    }
    fn requests(&self, commands: impl IntoIterator<Item = Command>) -> Result<Vec<Value>, Error> {
        let mut state = self.state.lock()?;
        let result = self.requests_locked(&mut state, commands);
        if matches!(&result, Err(error) if !matches!(error, Error::Protocol(_) | Error::AlreadySubscribed(_)))
        {
            state.rpc.retire();
            self.control.retire();
        }
        result
    }
    fn requests_locked(
        &self,
        state: &mut State,
        commands: impl IntoIterator<Item = Command>,
    ) -> Result<Vec<Value>, Error> {
        let token = self.start(state)?;
        let mut input = commands.into_iter().peekable();
        let mut results = Vec::new();
        while input.peek().is_some() {
            self.control.remaining()?;
            let commands: Vec<_> = input.by_ref().take(rpc::MAX_PENDING).collect();
            self.reserve(commands.len(), std::mem::size_of::<Value>())?;
            let now = state.now()?;
            let operation = state
                .operation
                .as_ref()
                .ok_or_else(|| invalid("missing_rpc_operation"))?;
            let prepared = if state.stream.is_websocket() {
                state.rpc.queue(operation, commands, now)
            } else {
                state.rpc.queue_lines(operation, commands, now)
            }
            .map_err(|e| Self::map_shared(&self.control, e))?;
            let mut ordered: Vec<Option<Result<Value, Error>>> =
                (0..prepared.ids().len()).map(|_| None).collect();
            let dispatch = token
                .begin()
                .map_err(|e| Error::IOError(io::Error::new(io::ErrorKind::ConnectionAborted, e)))?;
            let now = state.now()?;
            state
                .rpc
                .mark_sent(&prepared, now)
                .map_err(|e| Self::map_shared(&self.control, e))?;
            state.calls = state
                .calls
                .checked_add(prepared.ids().len())
                .ok_or_else(|| invalid("call_count_exhausted"))?;
            state.stream.send(prepared.wire())?;
            drop(dispatch);
            let captured = state.rpc.token();
            let mut remaining = ordered.len();
            while remaining != 0 || state.framer.has_partial() {
                self.control.remaining()?;
                let now = state.now()?;
                state
                    .rpc
                    .poll(now)
                    .map_err(|e| Self::map_shared(&self.control, e))?;
                // Only the native line stream reads into it.
                #[cfg_attr(target_arch = "wasm32", allow(unused_mut))]
                let mut buffer = [0; rpc::tcp::MAX_TCP_CHUNK];
                let (read, mut text) = match &mut state.stream {
                    Driver::Browser(stream) => (0, Some(stream.read_text()?)),
                };
                let mut at = 0;
                while at < read || text.is_some() {
                    let now = state.now()?;
                    let frame = if let Some(text) = text.take() {
                        state
                            .rpc
                            .decode(&captured, text.as_str(), now)
                            .map_err(|e| Self::map_shared(&self.control, e))?
                    } else {
                        let step = state
                            .framer
                            .receive(&mut state.rpc, &captured, &buffer[at..read], now)
                            .map_err(|e| Self::map_shared(&self.control, e))?;
                        at += step.consumed;
                        step.frame
                    };
                    if let Some(frame) = frame {
                        // Native root, source and absolute time are checked
                        // after parsing as well as by the portable dispatcher.
                        self.control.remaining()?;
                        let now = state.now()?;
                        let answers = state
                            .rpc
                            .accept_frame(frame, now)
                            .map_err(|e| Self::map_shared(&self.control, e))?;
                        for answer in answers {
                            let (id, outcome, _reservation) = answer.into_parts();
                            let index = prepared
                                .ids()
                                .iter()
                                .position(|expected| *expected == id)
                                .ok_or_else(|| invalid("unexpected_result"))?;
                            if ordered[index].is_some() {
                                return Err(invalid("duplicate_result"));
                            }
                            ordered[index] = Some(match outcome {
                                Outcome::Value(value) => Ok(value),
                                Outcome::RpcError { code, broadcast } => {
                                    Err(Error::Protocol(json!({"code":code,
                                        "message":broadcast.map(rpc::BroadcastError::compatibility_message)})))
                                }
                                Outcome::FeeUnavailable => Ok(json!(-1.0)),
                            });
                            remaining -= 1;
                        }
                        Self::notices(state)?;
                    }
                }
            }
            self.control.remaining()?;
            // Drain every member before returning a normal RPC rejection, so
            // a usable connection never inherits another member's response.
            for answer in ordered {
                results.push(answer.ok_or_else(|| invalid("missing_result"))??);
            }
        }
        Ok(results)
    }
    fn notices(state: &mut State) -> Result<(), Error> {
        for notice in state.rpc.take_notices() {
            let (key, value, _reservation) = notice.into_parts();
            if matches!(key, NoticeKey::Header)
                || matches!(&key, NoticeKey::Script(hash) if state.watched.contains(hash))
            {
                // An empty history is also a change (for example a mempool eviction).
                state.watch_revision = state
                    .watch_revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("watch_revision"))?;
            }
            match key {
                NoticeKey::Header => state.header = Some(serde_json::from_value(value)?),
                NoticeKey::Script(hash) => {
                    state.statuses.insert(hash, serde_json::from_value(value)?);
                }
            }
        }
        Ok(())
    }
    pub(super) fn watch_scripts(&self, scripts: &[bitcoin::ScriptBuf]) -> Result<u64, Error> {
        let wanted: BTreeSet<_> = scripts
            .iter()
            .map(|script| rpc::ElectrumScriptHash::new(script))
            .collect();
        if wanted.is_empty() || wanted.len() > rpc::MAX_SUBSCRIPTIONS {
            return Err(invalid("watch_coverage"));
        }
        let mut state = self.state.lock()?;
        if wanted != state.watched {
            let mut changes: Vec<_> = state
                .watched
                .difference(&wanted)
                .copied()
                .map(Command::ScriptUnsubscribe)
                .collect();
            changes.push(Command::HeadersSubscribe);
            changes.extend(
                wanted
                    .iter()
                    .filter(|hash| !state.rpc.script_subscribed(hash))
                    .copied()
                    .map(Command::ScriptSubscribe),
            );
            self.requests_locked(&mut state, changes)?;
            state.watched = wanted;
            state.watch_revision = state
                .watch_revision
                .checked_add(1)
                .ok_or_else(|| invalid("watch_revision"))?;
        }

        {
            self.start(&mut state)?;
            let captured = state.rpc.token();
            // The WebSocket helper reads while the engine is idle. Drain its bounded queue.
            for _ in 0..=rpc::MAX_SUBSCRIPTIONS {
                let Driver::Browser(stream) = &mut state.stream;
                let Some(text) = stream.try_read_text()? else {
                    return Ok(state.watch_revision);
                };
                let now = state.now()?;
                let frame = state
                    .rpc
                    .decode(&captured, &text, now)
                    .map_err(|e| Self::map_shared(&self.control, e))?
                    .ok_or_else(|| invalid("stale_watch_frame"))?;
                self.control.remaining()?;
                let checked_at = state.now()?;
                if !state
                    .rpc
                    .accept_frame(frame, checked_at)
                    .map_err(|e| Self::map_shared(&self.control, e))?
                    .is_empty()
                {
                    return Err(invalid("unexpected_watch_reply"));
                }
                Self::notices(&mut state)?;
            }
            Err(invalid("watch_overflow"))
        }
    }

    fn one(&self, command: Command) -> Result<Value, Error> {
        self.requests([command])?
            .pop()
            .ok_or_else(|| invalid("missing_result"))
    }
    fn typed<T: DeserializeOwned>(&self, command: Command) -> Result<T, Error> {
        Ok(serde_json::from_value(self.one(command)?)?)
    }
    fn array<T: DeserializeOwned>(&self, command: Command) -> Result<Vec<T>, Error> {
        let value = self.one(command)?;
        self.reserve(
            value
                .as_array()
                .ok_or_else(|| invalid("array_shape"))?
                .len(),
            std::mem::size_of::<T>(),
        )?;
        Ok(serde_json::from_value(value)?)
    }
    fn transaction(&self, value: &Value) -> Result<Transaction, Error> {
        let memory = self.memory()?;
        rpc::decode_transaction(
            value.as_str().ok_or_else(|| invalid("transaction_shape"))?,
            &memory.shared(),
        )
        .map_err(|e| Self::map_shared(&self.control, e))
    }
    fn command(method: &str, params: impl IntoIterator<Item = Param>) -> Result<Command, Error> {
        let params: Vec<_> = params.into_iter().take(3).collect();
        let n = params.len();
        let height = |index: usize| match params.get(index) {
            Some(Param::U32(value)) => Ok(*value),
            Some(Param::Usize(value)) => u32::try_from(*value).map_err(|_| unsupported()),
            _ => Err(unsupported()),
        };
        let script_hash = |index: usize| match params.get(index) {
            Some(Param::String(hash)) => hash
                .parse::<rpc::ElectrumScriptHash>()
                .map_err(|_| unsupported()),
            _ => Err(unsupported()),
        };
        match (method, n) {
            ("server.ping", 0) => Ok(Command::Ping),
            ("blockchain.block.header", 1) => Ok(Command::Header(height(0)?)),
            ("blockchain.block.headers", 2) => Ok(Command::Headers {
                start: height(0)?,
                count: height(1)?,
            }),
            ("blockchain.headers.subscribe", 0) => Ok(Command::HeadersSubscribe),
            // The three a payment's chain reading sends together with others
            // (`session::payment_chain`), in the shape `Batch` gives them.
            ("blockchain.scripthash.get_history", 1) => Ok(Command::History(script_hash(0)?)),
            ("blockchain.scripthash.listunspent", 1) => Ok(Command::Unspent(script_hash(0)?)),
            ("blockchain.transaction.get", 1) => match params.first() {
                Some(Param::String(txid)) => txid
                    .parse()
                    .map(Command::Transaction)
                    .map_err(|_| unsupported()),
                _ => Err(unsupported()),
            },
            ("blockchain.estimatefee", 1) => Ok(Command::EstimateFee {
                blocks: height(0)?,
                mode: None,
            }),
            ("blockchain.relayfee" | "server.relayfee", 0) => Ok(Command::RelayFee),
            ("mempool.get_info", 0) => Ok(Command::MempoolInfo),
            _ => Err(unsupported()),
        }
    }
}

impl ElectrumApi for NativeClient {
    fn raw_call(
        &self,
        method: &str,
        params: impl IntoIterator<Item = Param>,
    ) -> Result<Value, Error> {
        self.one(Self::command(method, params)?)
    }
    fn batch_call(&self, batch: &Batch) -> Result<Vec<Value>, Error> {
        if batch.iter().count() > rpc::MAX_PENDING {
            return Err(unsupported());
        }
        self.requests(
            batch
                .iter()
                .map(|(method, params)| Self::command(method, params.clone()))
                .collect::<Result<Vec<_>, _>>()?,
        )
    }
    fn block_header(&self, height: usize) -> Result<Header, Error> {
        header(&self.one(Command::Header(u32_height(height)?))?)
    }
    fn block_header_raw(&self, height: usize) -> Result<Vec<u8>, Error> {
        Ok(serialize(&self.block_header(height)?))
    }
    fn batch_block_header<I>(&self, heights: I) -> Result<Vec<Header>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        self.requests(heights.into_iter().map(|h| Command::Header(*h.borrow())))?
            .iter()
            .map(header)
            .collect()
    }
    fn batch_block_header_raw<I>(&self, heights: I) -> Result<Vec<Vec<u8>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<u32>,
    {
        Ok(self
            .batch_block_header(heights)?
            .iter()
            .map(serialize)
            .collect())
    }
    fn block_headers_subscribe_raw(&self) -> Result<RawHeaderNotification, Error> {
        self.typed(Command::HeadersSubscribe)
    }
    fn block_headers_pop_raw(&self) -> Result<Option<RawHeaderNotification>, Error> {
        Ok(self.state.lock()?.header.take())
    }
    fn block_headers(&self, start: usize, count: usize) -> Result<GetHeadersRes, Error> {
        let value = self.one(Command::Headers {
            start: u32_height(start)?,
            count: u32_height(count)?,
        })?;
        let count = usize::try_from(
            value["count"]
                .as_u64()
                .ok_or_else(|| invalid("headers_count"))?,
        )
        .map_err(|_| invalid("headers_count"))?;
        self.reserve(count, std::mem::size_of::<Header>())?;
        let headers = match self.state.lock()?.rpc.protocol() {
            Some(Protocol::Modern) => value["headers"]
                .as_array()
                .ok_or_else(|| invalid("headers_shape"))?
                .iter()
                .map(header)
                .collect::<Result<Vec<_>, _>>()?,
            Some(Protocol::Legacy) => value["hex"]
                .as_str()
                .ok_or_else(|| invalid("headers_shape"))?
                .as_bytes()
                .chunks_exact(160)
                .map(|bytes| {
                    let bytes = <[u8; 80]>::from_hex(
                        std::str::from_utf8(bytes).map_err(|_| invalid("header_hex"))?,
                    )
                    .map_err(|_| invalid("header_hex"))?;
                    Ok(deserialize(&bytes)?)
                })
                .collect::<Result<Vec<Header>, Error>>()?,
            None => return Err(invalid("missing_protocol")),
        };
        let mut result: GetHeadersRes =
            serde_json::from_value(json!({"count":value["count"],"max":value["max"]}))?;
        result.headers = headers;
        Ok(result)
    }
    fn transaction_get(&self, txid: &Txid) -> Result<Transaction, Error> {
        self.transaction(&self.one(Command::Transaction(*txid))?)
    }
    fn batch_transaction_get<'t, I>(&self, txids: I) -> Result<Vec<Transaction>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        self.requests(
            txids
                .into_iter()
                .map(|id| Command::Transaction(**id.borrow())),
        )?
        .into_iter()
        .map(|v| self.transaction(&v))
        .collect()
    }
    fn transaction_get_raw(&self, txid: &Txid) -> Result<Vec<u8>, Error> {
        let tx = self.transaction_get(txid)?;
        self.reserve(tx.total_size(), 1)?;
        Ok(serialize(&tx))
    }
    fn batch_transaction_get_raw<'t, I>(&self, txids: I) -> Result<Vec<Vec<u8>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'t Txid>,
    {
        self.batch_transaction_get(txids)?
            .into_iter()
            .map(|tx| {
                self.reserve(tx.total_size(), 1)?;
                Ok(serialize(&tx))
            })
            .collect()
    }
    fn transaction_broadcast_raw(&self, bytes: &[u8]) -> Result<Txid, Error> {
        // The lease's guarded broadcast entry reserves/decodes before calling.
        let tx: Transaction = deserialize(bytes)?;
        self.typed(Command::Broadcast(Arc::new(tx)))
    }
    fn estimate_fee(&self, blocks: usize, mode: Option<EstimationMode>) -> Result<f64, Error> {
        self.typed(Command::EstimateFee {
            blocks: u32_height(blocks)?,
            mode: mode.map(|m| match m {
                EstimationMode::Conservative => FeeMode::Conservative,
                EstimationMode::Economical => FeeMode::Economical,
            }),
        })
    }
    fn batch_estimate_fee<I>(&self, blocks: I) -> Result<Vec<f64>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<usize>,
    {
        let mut input = blocks.into_iter().peekable();
        let mut result = Vec::new();
        while input.peek().is_some() {
            let batch = input
                .by_ref()
                .take(rpc::MAX_PENDING)
                .map(|value| {
                    Ok(Command::EstimateFee {
                        blocks: u32_height(*value.borrow())?,
                        mode: None,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            result.extend(
                self.requests(batch)?
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect::<Result<Vec<f64>, _>>()?,
            );
        }
        Ok(result)
    }
    fn relay_fee(&self) -> Result<f64, Error> {
        self.typed(Command::RelayFee)
    }
    fn script_get_balance(&self, script: &Script) -> Result<GetBalanceRes, Error> {
        self.typed(Command::Balance(rpc::ElectrumScriptHash::new(script)))
    }
    fn batch_script_get_balance<'s, I>(&self, scripts: I) -> Result<Vec<GetBalanceRes>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.requests(
            scripts
                .into_iter()
                .map(|s| Command::Balance(rpc::ElectrumScriptHash::new(*s.borrow()))),
        )?
        .into_iter()
        .map(|v| Ok(serde_json::from_value(v)?))
        .collect()
    }
    fn script_get_history(&self, script: &Script) -> Result<Vec<GetHistoryRes>, Error> {
        self.array(Command::History(rpc::ElectrumScriptHash::new(script)))
    }
    fn batch_script_get_history<'s, I>(&self, scripts: I) -> Result<Vec<Vec<GetHistoryRes>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.requests(
            scripts
                .into_iter()
                .map(|s| Command::History(rpc::ElectrumScriptHash::new(*s.borrow()))),
        )?
        .into_iter()
        .map(|v| {
            self.reserve(
                v.as_array().ok_or_else(|| invalid("history_shape"))?.len(),
                std::mem::size_of::<GetHistoryRes>(),
            )?;
            Ok(serde_json::from_value(v)?)
        })
        .collect()
    }
    fn script_list_unspent(&self, script: &Script) -> Result<Vec<ListUnspentRes>, Error> {
        self.array(Command::Unspent(rpc::ElectrumScriptHash::new(script)))
    }
    fn batch_script_list_unspent<'s, I>(
        &self,
        scripts: I,
    ) -> Result<Vec<Vec<ListUnspentRes>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        self.requests(
            scripts
                .into_iter()
                .map(|s| Command::Unspent(rpc::ElectrumScriptHash::new(*s.borrow()))),
        )?
        .into_iter()
        .map(|v| {
            self.reserve(
                v.as_array().ok_or_else(|| invalid("unspent_shape"))?.len(),
                std::mem::size_of::<ListUnspentRes>(),
            )?;
            Ok(serde_json::from_value(v)?)
        })
        .collect()
    }
    fn transaction_get_merkle(&self, txid: &Txid, height: usize) -> Result<GetMerkleRes, Error> {
        self.typed(Command::UnverifiedMerklePath {
            txid: *txid,
            height: u32_height(height)?,
        })
    }
    fn batch_transaction_get_merkle<I>(&self, txids: I) -> Result<Vec<GetMerkleRes>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<(Txid, usize)>,
    {
        let mut input = txids.into_iter().peekable();
        let mut result = Vec::new();
        while input.peek().is_some() {
            let batch = input
                .by_ref()
                .take(rpc::MAX_PENDING)
                .map(|item| {
                    let (txid, height) = *item.borrow();
                    Ok(Command::UnverifiedMerklePath {
                        txid,
                        height: u32_height(height)?,
                    })
                })
                .collect::<Result<Vec<_>, Error>>()?;
            result.extend(
                self.requests(batch)?
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect::<Result<Vec<_>, _>>()?,
            );
        }
        Ok(result)
    }
    fn script_subscribe(&self, script: &Script) -> Result<Option<ScriptStatus>, Error> {
        let hash = rpc::ElectrumScriptHash::new(script);
        if self.state.lock()?.rpc.script_subscribed(&hash) {
            return Err(Error::AlreadySubscribed(script.to_electrum_scripthash()));
        }
        let value = self.typed(Command::ScriptSubscribe(hash))?;
        Ok(value)
    }
    fn batch_script_subscribe<'s, I>(&self, scripts: I) -> Result<Vec<Option<ScriptStatus>>, Error>
    where
        I: IntoIterator + Clone,
        I::Item: Borrow<&'s Script>,
    {
        let mut input = scripts.into_iter().peekable();
        let mut result = Vec::new();
        while input.peek().is_some() {
            let mut hashes = BTreeSet::new();
            let mut commands = Vec::new();
            for item in input.by_ref().take(rpc::MAX_PENDING) {
                let script = *item.borrow();
                let hash = rpc::ElectrumScriptHash::new(script);
                if self.state.lock()?.rpc.script_subscribed(&hash) || !hashes.insert(hash) {
                    return Err(Error::AlreadySubscribed(script.to_electrum_scripthash()));
                }
                commands.push(Command::ScriptSubscribe(hash));
            }
            result.extend(
                self.requests(commands)?
                    .into_iter()
                    .map(serde_json::from_value)
                    .collect::<Result<Vec<Option<ScriptStatus>>, _>>()?,
            );
        }
        Ok(result)
    }
    fn script_unsubscribe(&self, script: &Script) -> Result<bool, Error> {
        let hash = rpc::ElectrumScriptHash::new(script);
        if !self.state.lock()?.rpc.script_subscribed(&hash) {
            return Err(Error::NotSubscribed(script.to_electrum_scripthash()));
        }
        let removed: bool = self.typed(Command::ScriptUnsubscribe(hash))?;
        if removed {
            let mut state = self.state.lock()?;
            state.statuses.remove(&hash);
        }
        Ok(removed)
    }
    fn script_pop(&self, script: &Script) -> Result<Option<ScriptStatus>, Error> {
        Ok(self
            .state
            .lock()?
            .statuses
            .remove(&rpc::ElectrumScriptHash::new(script))
            .flatten())
    }
    fn ping(&self) -> Result<(), Error> {
        self.typed(Command::Ping)
    }
    fn calls_made(&self) -> Result<usize, Error> {
        Ok(self.state.lock()?.calls)
    }
    // These extensions have no native wallet consumer. Refuse locally rather
    // than bypass the shared method/validation inventory with arbitrary RPC.
    fn server_features(&self) -> Result<ServerFeaturesRes, Error> {
        Err(unsupported())
    }
    // The Post-quantum fee floor's live minimum (`wallet::p2mr_payment`).
    fn mempool_get_info(&self) -> Result<MempoolInfoRes, Error> {
        // A protocol 1.6 method: an older server is not asked, which would retire the
        // shared connection.
        if self.state.lock()?.rpc.protocol() == Some(rpc::Protocol::Legacy) {
            return Err(unsupported());
        }
        self.typed(Command::MempoolInfo)
    }
    fn transaction_broadcast_package_raw<T: AsRef<[u8]>>(
        &self,
        _: &[T],
    ) -> Result<BroadcastPackageRes, Error> {
        Err(unsupported())
    }
    fn txid_from_pos(&self, _: usize, _: usize) -> Result<Txid, Error> {
        Err(unsupported())
    }
    fn txid_from_pos_with_merkle(&self, _: usize, _: usize) -> Result<TxidFromPosRes, Error> {
        Err(unsupported())
    }
}
