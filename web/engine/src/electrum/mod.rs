//! Bounded protocol dispatch. Hosts own sockets, current time and operation lifetimes.
//! Mark admission immediately before sending the exact prepared bytes. This
//! library opens no sockets and creates no task or channel queues.
#![forbid(unsafe_code)]
mod allocation;
mod bounded_json;
mod broadcast;
mod command;
mod frame;
pub mod scan;
pub mod tcp;
mod tracked;
pub use broadcast::BroadcastError;
pub use command::{decode_transaction, Command, FeeMode, Protocol};
pub use electrum_streaming_client::ElectrumScriptHash;
use electrum_streaming_client::{
    Event, MaybeBatch, RawNotificationOrResponse, RawResponse, SatisfiedRequest, State, Version,
};
use roundtable_core::transport::{
    authority::AdmissionGate,
    memory::{MemoryBudget, MemoryGuard},
    time::{Deadline, Moment},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
pub const MAX_PENDING: usize = 64;
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_OPERATION_WIRE_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_SUBSCRIPTIONS: usize = 1024;
/// One reply per pending request plus one update per subscription/header.
pub const MAX_FRAME_ITEMS: usize = MAX_PENDING + MAX_SUBSCRIPTIONS + 1;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Evidence,
    Bulk,
}
impl Role {
    fn idle(self) -> Duration {
        match self {
            Self::Evidence => Duration::from_secs(3),
            Self::Bulk => Duration::from_secs(30),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Retired,
    Stale,
    Deadline,
    Limit,
    IdsExhausted,
    Version,
    Framing,
    Malformed,
    Validation,
    Txid,
    Merkle,
    Unsent,
    Duplicate,
    UnknownId,
    Binding,
    Library,
}
#[derive(Clone, Debug)]
pub struct ConnectionToken(Arc<()>);
#[derive(Clone, Debug)]
pub struct OperationToken {
    connection: Arc<()>,
    operation: Arc<()>,
}
impl OperationToken {
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.connection, &other.connection)
            && Arc::ptr_eq(&self.operation, &other.operation)
    }
}
pub struct Prepared {
    token: OperationToken,
    ids: Vec<u32>,
    wire: String,
    _memory: MemoryGuard,
}
impl Prepared {
    pub fn wire(&self) -> &str {
        &self.wire
    }
    pub fn ids(&self) -> &[u32] {
        &self.ids
    }
}
#[derive(Debug)]
pub enum Outcome {
    Value(Value),
    RpcError {
        code: Option<i64>,
        broadcast: Option<BroadcastError>,
    },
    FeeUnavailable,
}
/// Its reservation follows decoded data through the host's eventual wallet CAS.
/// Additional copies/conversions require their own reservation before allocation.
pub struct Answer {
    pub id: u32,
    pub operation: OperationToken,
    command: Command,
    outcome: Outcome,
    memory: MemoryGuard,
    observed_at: Moment,
}
impl Answer {
    pub fn command(&self) -> &Command {
        &self.command
    }
    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }
    pub fn reservation(&self) -> MemoryGuard {
        self.memory.clone()
    }
    pub fn observed_at(&self) -> Moment {
        self.observed_at
    }
    /// Move the result without cloning its JSON tree. The host must retain the
    /// returned reservation through conversion and the final consuming commit.
    pub fn into_parts(self) -> (u32, Outcome, MemoryGuard) {
        (self.id, self.outcome, self.memory)
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum NoticeKey {
    Header,
    Script(ElectrumScriptHash),
}
pub struct Notice {
    pub key: NoticeKey,
    value: Value,
    _memory: MemoryGuard,
}
impl Notice {
    pub fn value(&self) -> &Value {
        &self.value
    }
    pub fn into_parts(self) -> (NoticeKey, Value, MemoryGuard) {
        (self.key, self.value, self._memory)
    }
}
pub struct FrameTicket {
    connection: Arc<()>,
    serial: u64,
}
type Incoming = (
    u32,
    Result<Value, Value>,
    command::Class,
    Option<(Option<i64>, Option<BroadcastError>)>,
);
struct ParsedFrame {
    observed_at: Moment,
    token: Option<OperationToken>,
    memory: MemoryGuard,
    incoming: Vec<Incoming>,
    notices: Vec<(NoticeKey, Value)>,
}
pub struct Failure {
    pub id: u32,
    pub operation: OperationToken,
    pub may_have_sent: bool,
}
struct Pending {
    command: Command,
    sent: bool,
}
struct Operation {
    token: OperationToken,
    owner: AdmissionGate,
    until: Deadline,
    last_activity: Moment,
    memory: MemoryGuard,
    wire: usize,
}
pub struct Connection {
    identity: Arc<()>,
    role: Role,
    live: bool,
    next: u32,
    version: Option<Protocol>,
    version_queued: bool,
    state: State<tracked::Tracked>,
    pending: BTreeMap<u32, Pending>,
    operation: Option<Operation>,
    fixed: MemoryGuard,
    failures: Vec<Failure>,
    staged: Option<(u64, ParsedFrame)>,
    next_frame: u64,
    scripts: BTreeSet<ElectrumScriptHash>,
    header_confirmed: bool,
    notices: BTreeMap<NoticeKey, Notice>,
    idle_wire: usize,
    clock_latest: Option<Moment>,
}
impl Connection {
    pub fn new(role: Role, budget: &'static MemoryBudget) -> Result<Self, Error> {
        if budget.limit() > MAX_RETAINED_BYTES {
            return Err(Error::Limit);
        }
        let fixed = MemoryGuard::new_in(budget);
        if !fixed.charge(512 * 1024) {
            return Err(Error::Limit);
        }
        Ok(Self {
            identity: Arc::new(()),
            role,
            live: true,
            next: 1,
            version: None,
            version_queued: false,
            state: State::new(),
            pending: BTreeMap::new(),
            operation: None,
            fixed,
            failures: Vec::new(),
            staged: None,
            next_frame: 1,
            scripts: BTreeSet::new(),
            header_confirmed: false,
            notices: BTreeMap::new(),
            idle_wire: 0,
            clock_latest: None,
        })
    }
    pub fn token(&self) -> ConnectionToken {
        ConnectionToken(Arc::clone(&self.identity))
    }
    pub fn protocol(&self) -> Option<Protocol> {
        self.version
    }
    pub fn script_subscribed(&self, hash: &ElectrumScriptHash) -> bool {
        self.scripts.contains(hash)
    }
    pub fn pending(&self) -> usize {
        self.pending.len()
    }
    pub fn is_live(&self) -> bool {
        self.live
    }
    fn observe(&mut self, now: Moment) -> Result<(), Error> {
        if self
            .clock_latest
            .is_some_and(|old| now.elapsed_since(old).is_err())
        {
            self.retire();
            return Err(Error::Deadline);
        }
        self.clock_latest = Some(now);
        Ok(())
    }
    pub fn begin(
        &mut self,
        owner: AdmissionGate,
        until: Deadline,
        now: Moment,
    ) -> Result<OperationToken, Error> {
        self.begin_with_memory(owner, until, now, MemoryGuard::new_in(self.fixed.budget()))
    }
    /// Use the host operation's existing reservation so native candidate/CAS
    /// ownership retains all decoded allocations after socket/lease retirement.
    pub fn begin_with_memory(
        &mut self,
        owner: AdmissionGate,
        until: Deadline,
        now: Moment,
        memory: MemoryGuard,
    ) -> Result<OperationToken, Error> {
        if !std::ptr::eq(memory.budget(), self.fixed.budget()) {
            return Err(Error::Binding);
        }
        if !self.live {
            return Err(Error::Retired);
        }
        if self.operation.is_some() || self.staged.is_some() {
            return Err(Error::Busy);
        }
        if !owner.is_current() || until.check(now).is_err() {
            return Err(Error::Deadline);
        }
        self.observe(now)?;
        self.idle_wire = 0;
        let token = OperationToken {
            connection: Arc::clone(&self.identity),
            operation: Arc::new(()),
        };
        self.operation = Some(Operation {
            token: token.clone(),
            owner,
            until,
            last_activity: now,
            memory,
            wire: 0,
        });
        Ok(token)
    }
    fn check(&self, token: &OperationToken, now: Moment) -> Result<(), Error> {
        if !self.live {
            return Err(Error::Retired);
        }
        let op = self.operation.as_ref().ok_or(Error::Stale)?;
        if !op.token.same(token) {
            return Err(Error::Stale);
        }
        if !op.owner.is_current() || op.until.check(now).is_err() {
            return Err(Error::Deadline);
        }
        if self.pending.values().any(|p| p.sent)
            && now
                .elapsed_since(op.last_activity)
                .map_err(|_| Error::Deadline)?
                >= self.role.idle()
        {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    fn checked(&mut self, token: &OperationToken, now: Moment) -> Result<(), Error> {
        let result = self.check(token, now);
        if matches!(result, Err(Error::Deadline)) {
            self.retire();
        }
        result?;
        self.observe(now)
    }
    pub fn queue(
        &mut self,
        token: &OperationToken,
        commands: Vec<Command>,
        now: Moment,
    ) -> Result<Prepared, Error> {
        self.queue_encoded(token, commands, now, false)
    }
    /// Native Electrum compatibility: each member is independently delimited.
    /// Correlation, bounds and validation are identical to the JSON batch path.
    pub fn queue_lines(
        &mut self,
        token: &OperationToken,
        commands: Vec<Command>,
        now: Moment,
    ) -> Result<Prepared, Error> {
        self.queue_encoded(token, commands, now, true)
    }
    fn queue_encoded(
        &mut self,
        token: &OperationToken,
        commands: Vec<Command>,
        now: Moment,
        lines: bool,
    ) -> Result<Prepared, Error> {
        self.checked(token, now)?;
        if self.staged.is_some() {
            return Err(Error::Busy);
        }
        if commands.is_empty() || commands.len() > MAX_PENDING - self.pending.len() {
            return Err(Error::Limit);
        }
        if self.version.is_none() {
            if self.version_queued
                || commands.len() != 1
                || !matches!(commands[0], Command::Version)
            {
                return Err(Error::Version);
            }
        } else if commands.iter().any(|c| matches!(c, Command::Version)) {
            return Err(Error::Version);
        }
        if self.version != Some(Protocol::Modern)
            && commands.iter().any(|c| {
                matches!(
                    c,
                    Command::EstimateFee { mode: Some(_), .. } | Command::MempoolInfo
                )
            })
        {
            return Err(Error::Version);
        }
        let mut occupied = self.scripts.clone();
        for pending in self.pending.values() {
            if let Command::ScriptSubscribe(hash) = &pending.command {
                occupied.insert(*hash);
            }
        }
        for command in &commands {
            match command {
                Command::ScriptSubscribe(hash)=>{if !occupied.insert(*hash) {return Err(Error::Duplicate);}},
                Command::ScriptUnsubscribe(hash)=>{
                    if !self.scripts.contains(hash) || self.pending.values().any(|p|matches!(&p.command,Command::ScriptSubscribe(h)|Command::ScriptUnsubscribe(h) if h==hash)) {return Err(Error::Binding);}
                },
                _=>{}
            }
        }
        if occupied.len() > MAX_SUBSCRIPTIONS {
            return Err(Error::Limit);
        }
        let next = match self.next.checked_add(commands.len() as u32) {
            Some(next) => next,
            None => {
                self.retire();
                return Err(Error::IdsExhausted);
            }
        };
        let memory = self.operation.as_ref().ok_or(Error::Stale)?.memory.clone();
        let mut reservation = 0usize;
        for command in &commands {
            reservation = reservation
                .checked_add(command.reservation()?)
                .ok_or(Error::Limit)?;
        }
        if !memory.charge(reservation) {
            return Err(Error::Limit);
        }
        let mut requests = commands
            .iter()
            .map(|c| c.request().map(tracked::Tracked))
            .collect::<Result<Vec<_>, _>>()?;
        let ids = (self.next..next).collect::<Vec<_>>();
        let requests = if requests.len() == 1 {
            MaybeBatch::Single(requests.remove(0))
        } else {
            MaybeBatch::Batch(requests)
        };
        let raw = self.state.track_request(&mut self.next, requests);
        let encoded = if lines {
            let mut buffer = Vec::new();
            let requests = match raw {
                MaybeBatch::Single(request) => vec![request],
                MaybeBatch::Batch(requests) => requests,
            };
            let result = requests.iter().try_for_each(|request| {
                serde_json::to_writer(&mut buffer, request)?;
                buffer.push(b'\n');
                Ok::<_, serde_json::Error>(())
            });
            result.map(|()| String::from_utf8(buffer).expect("JSON is UTF-8"))
        } else {
            serde_json::to_string(&raw)
        };
        let wire = match encoded {
            Ok(wire) => wire,
            Err(_) => {
                self.retire();
                return Err(Error::Malformed);
            }
        };
        if wire.len() > MAX_MESSAGE_BYTES {
            self.retire();
            return Err(Error::Limit);
        }
        for (id, command) in ids.iter().copied().zip(commands) {
            self.pending.insert(
                id,
                Pending {
                    command,
                    sent: false,
                },
            );
        }
        self.version_queued = true;
        Ok(Prepared {
            token: token.clone(),
            ids,
            wire,
            _memory: memory,
        })
    }
    /// Driver admission only: call immediately before exact-byte send in the
    /// same synchronous turn. A later send failure may have transmitted bytes.
    pub fn mark_sent(&mut self, prepared: &Prepared, now: Moment) -> Result<(), Error> {
        self.checked(&prepared.token, now)?;
        if self.staged.is_some() {
            return Err(Error::Busy);
        }
        for id in &prepared.ids {
            let pending = self.pending.get(id).ok_or(Error::UnknownId)?;
            if pending.sent {
                return Err(Error::Duplicate);
            }
        }
        let any_sent = self.pending.values().any(|p| p.sent);
        for id in &prepared.ids {
            self.pending.get_mut(id).ok_or(Error::UnknownId)?.sent = true;
        }
        if !any_sent {
            self.operation.as_mut().ok_or(Error::Stale)?.last_activity = now;
        }
        Ok(())
    }
    /// Parse/validate without making any result observable. The host must
    /// obtain a fresh clock sample and call accept_frame after this work.
    pub fn decode(
        &mut self,
        connection: &ConnectionToken,
        text: &str,
        now: Moment,
    ) -> Result<Option<FrameTicket>, Error> {
        self.decode_inner(connection, text, now, true)
    }
    fn decode_inner(
        &mut self,
        connection: &ConnectionToken,
        text: &str,
        now: Moment,
        charge_wire: bool,
    ) -> Result<Option<FrameTicket>, Error> {
        if !Arc::ptr_eq(&self.identity, &connection.0) {
            return Ok(None);
        }
        if !self.live {
            return Err(Error::Retired);
        }
        self.observe(now)?;
        if self.staged.is_some() {
            return Err(Error::Busy);
        }
        let serial = self.next_frame;
        let Some(next) = serial.checked_add(1) else {
            self.retire();
            return Err(Error::IdsExhausted);
        };
        let result = self.receive(text, now, charge_wire);
        match result {
            Ok(frame) => {
                self.next_frame = next;
                self.staged = Some((serial, frame));
                Ok(Some(FrameTicket {
                    connection: Arc::clone(&self.identity),
                    serial,
                }))
            }
            Err(error) => {
                self.retire();
                Err(error)
            }
        }
    }
    /// Commit a parsed frame only after a new owner/time/continuity check.
    pub fn accept_frame(&mut self, ticket: FrameTicket, now: Moment) -> Result<Vec<Answer>, Error> {
        if !Arc::ptr_eq(&ticket.connection, &self.identity)
            || self.staged.as_ref().map(|v| v.0) != Some(ticket.serial)
        {
            return Err(Error::Stale);
        }
        self.observe(now)?;
        let (_, frame) = self.staged.take().ok_or(Error::Stale)?;
        if let Some(token) = &frame.token {
            self.checked(token, now)?;
        }
        let result = self.apply_frame(frame, now);
        if result.is_err() {
            self.retire();
        }
        result
    }

    pub fn binary(&mut self, connection: &ConnectionToken) -> Result<(), Error> {
        if !Arc::ptr_eq(&self.identity, &connection.0) {
            return Ok(());
        }
        self.retire();
        Err(Error::Framing)
    }
    fn charge_wire(&mut self, bytes: usize, now: Moment) -> Result<(), Error> {
        if let Some(token) = self.operation.as_ref().map(|op| op.token.clone()) {
            self.checked(&token, now)?;
            let wire = &mut self.operation.as_mut().ok_or(Error::Stale)?.wire;
            *wire = wire
                .checked_add(bytes)
                .filter(|n| *n <= MAX_OPERATION_WIRE_BYTES)
                .ok_or(Error::Limit)?;
        } else {
            self.idle_wire = self
                .idle_wire
                .checked_add(bytes)
                .filter(|n| *n <= MAX_OPERATION_WIRE_BYTES)
                .ok_or(Error::Limit)?;
        }
        Ok(())
    }
    fn receive(
        &mut self,
        text: &str,
        now: Moment,
        charge_wire: bool,
    ) -> Result<ParsedFrame, Error> {
        if charge_wire {
            self.charge_wire(text.len(), now)?;
        }
        let token = self.operation.as_ref().map(|op| op.token.clone());
        let memory = if let Some(token) = &token {
            self.checked(token, now)?;
            let op = self.operation.as_mut().ok_or(Error::Stale)?;
            op.last_activity = now;
            op.memory.clone()
        } else {
            MemoryGuard::new_in(self.fixed.budget())
        };
        let (values, _decoded_charge) = frame::parse(text, &memory)?;
        let mut seen = BTreeSet::new();
        let mut incoming = Vec::new();
        let mut notices = Vec::new();
        // Prevalidate the entire frame. A malformed later member cannot lose
        // an earlier completion or silently promote a partial batch.
        for value in values {
            let Value::Object(mut object) = value else {
                return Err(Error::Malformed);
            };
            if object.get("jsonrpc").is_some_and(|v| v != "2.0") {
                return Err(Error::Malformed);
            }
            if object.contains_key("method") {
                if object.contains_key("id") {
                    return Err(Error::Malformed);
                }
                let params = object.remove("params").ok_or(Error::Validation)?;
                let Value::Array(mut items) = params else {
                    return Err(Error::Validation);
                };
                let (key, value) = match object.get("method").and_then(Value::as_str) {
                    Some("blockchain.headers.subscribe") if items.len() == 1 => {
                        Command::HeadersSubscribe.validate(&items[0], self.version, &memory)?;
                        (NoticeKey::Header, items.remove(0))
                    }
                    Some("blockchain.scripthash.subscribe") if items.len() == 2 => {
                        let hash = items[0]
                            .as_str()
                            .ok_or(Error::Validation)?
                            .parse()
                            .map_err(|_| Error::Validation)?;
                        command::status(&items[1])?;
                        (NoticeKey::Script(hash), items.remove(1))
                    }
                    _ => return Err(Error::Validation),
                };
                if !self.accepts_notice(&key) {
                    return Err(Error::Unsent);
                }
                notices.push((key, value));
                continue;
            }
            let id = object
                .remove("id")
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(Error::Malformed)?;
            if !seen.insert(id) {
                return Err(Error::Duplicate);
            }
            let pending = self.pending.get(&id).ok_or(Error::UnknownId)?;
            if !pending.sent {
                return Err(Error::Unsent);
            }
            let result = object.remove("result");
            let error = object.remove("error").filter(|e| !e.is_null());
            match (result, error) {
                (Some(value), None) => {
                    let class = pending.command.validate(&value, self.version, &memory)?;
                    incoming.push((id, Ok(value), class, None));
                }
                (None | Some(Value::Null), Some(error)) => {
                    let code = error.get("code").and_then(Value::as_i64);
                    let broadcast = matches!(pending.command, Command::Broadcast(_))
                        .then(|| BroadcastError::from_error(&error))
                        .flatten();
                    incoming.push((
                        id,
                        Err(error),
                        command::Class::Value,
                        Some((code, broadcast)),
                    ));
                }
                _ => return Err(Error::Malformed),
            }
        }
        Ok(ParsedFrame {
            observed_at: now,
            token,
            memory,
            incoming,
            notices,
        })
    }
    fn apply_frame(&mut self, frame: ParsedFrame, now: Moment) -> Result<Vec<Answer>, Error> {
        let ParsedFrame {
            observed_at,
            token,
            memory,
            incoming,
            notices,
        } = frame;
        let mut answers = Vec::new();
        let mut version_failed = false;
        for (id, result, class, rpc_error) in incoming {
            let event = self
                .state
                .process_incoming(RawNotificationOrResponse::Response(RawResponse {
                    version: Version,
                    id,
                    result,
                }))
                .map_err(|_| Error::Library)?;
            let outcome = match (event, rpc_error) {
                (Some(Event::Response(SatisfiedRequest::Custom { resp, .. })), None) => match class
                {
                    command::Class::Version(version) => {
                        self.version = Some(version);
                        Outcome::Value(resp)
                    }
                    command::Class::FeeUnavailable => Outcome::FeeUnavailable,
                    command::Class::Value => Outcome::Value(resp),
                },
                (None, Some((code, broadcast))) => Outcome::RpcError { code, broadcast },
                _ => return Err(Error::Library),
            };
            let command = self
                .pending
                .get(&id)
                .ok_or(Error::UnknownId)?
                .command
                .clone();
            version_failed |= matches!(
                (&command, &outcome),
                (Command::Version, Outcome::RpcError { .. })
            );
            answers.push(Answer {
                id,
                operation: token.as_ref().ok_or(Error::Stale)?.clone(),
                command,
                outcome,
                memory: memory.clone(),
                observed_at,
            });
        }
        for answer in &answers {
            self.pending.remove(&answer.id);
            if matches!(answer.outcome, Outcome::Value(_)) {
                match &answer.command {
                    Command::HeadersSubscribe => self.header_confirmed = true,
                    Command::ScriptSubscribe(hash) => {
                        self.scripts.insert(*hash);
                    }
                    Command::ScriptUnsubscribe(hash) => {
                        self.scripts.remove(hash);
                        self.notices.remove(&NoticeKey::Script(*hash));
                    }
                    _ => {}
                }
            }
        }
        for (key, value) in notices {
            if self.accepts_notice(&key) {
                self.notices.insert(
                    key.clone(),
                    Notice {
                        key,
                        value,
                        _memory: memory.clone(),
                    },
                );
            }
        }
        if let Some(op) = &mut self.operation {
            op.last_activity = now;
        }
        if version_failed {
            self.retire();
        }
        Ok(answers)
    }
    fn accepts_notice(&self, key: &NoticeKey) -> bool {
        match key {
            NoticeKey::Header => {
                self.header_confirmed
                    || self
                        .pending
                        .values()
                        .any(|p| p.sent && matches!(p.command, Command::HeadersSubscribe))
            }
            NoticeKey::Script(hash) => {
                self.scripts.contains(hash)
                    || self.pending.values().any(|p| {
                        p.sent && matches!(p.command,Command::ScriptSubscribe(h) if h==*hash)
                    })
            }
        }
    }
    pub fn take_notices(&mut self) -> Vec<Notice> {
        std::mem::take(&mut self.notices).into_values().collect()
    }
    pub fn next_wake(&self, now: Moment) -> Result<Option<Duration>, Error> {
        let Some(op) = &self.operation else {
            return Ok(None);
        };
        self.check(&op.token, now)?;
        let mut wait = op.until.remaining(now).map_err(|_| Error::Deadline)?;
        if self.pending.values().any(|p| p.sent) {
            let elapsed = now
                .elapsed_since(op.last_activity)
                .map_err(|_| Error::Deadline)?;
            wait = wait.min(
                self.role
                    .idle()
                    .checked_sub(elapsed)
                    .ok_or(Error::Deadline)?,
            );
        }
        Ok(Some(wait))
    }
    pub fn poll(&mut self, now: Moment) -> Result<(), Error> {
        if let Some(op) = &self.operation {
            let token = op.token.clone();
            self.checked(&token, now)?;
        }
        if self.live {
            self.observe(now)
        } else {
            Err(Error::Retired)
        }
    }
    pub fn finish(&mut self, token: &OperationToken, now: Moment) -> Result<(), Error> {
        self.checked(token, now)?;
        if !self.pending.is_empty() || self.staged.is_some() {
            return Err(Error::Busy);
        }
        self.operation = None;
        Ok(())
    }
    /// Cancellation closes this role only. Already-returned data keeps its
    /// process reservation after all connection state has been dropped.
    pub fn cancel(&mut self, token: &OperationToken) -> Result<(), Error> {
        if !self
            .operation
            .as_ref()
            .is_some_and(|op| op.token.same(token))
        {
            return Err(Error::Stale);
        }
        self.retire();
        Ok(())
    }
    pub fn retire(&mut self) {
        if !self.live {
            return;
        }
        self.live = false;
        if let Some(op) = self.operation.take() {
            self.failures.extend(
                std::mem::take(&mut self.pending)
                    .into_iter()
                    .map(|(id, p)| Failure {
                        id,
                        operation: op.token.clone(),
                        may_have_sent: p.sent,
                    }),
            );
        }
        self.staged = None;
        self.state.clear();
        self.notices.clear();
        self.scripts.clear();
        self.header_confirmed = false;
    }
    pub fn take_failures(&mut self) -> Vec<Failure> {
        std::mem::take(&mut self.failures)
    }
}
