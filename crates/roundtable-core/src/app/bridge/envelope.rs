//! Bounded application messages, separate from native journals and Nostr wire.
//!
//! A channel identifies one host-owned connection to one session; the host must
//! allocate it freshly and retain the original review/token off the wire. These
//! values grant no signing, storage, retry, clock or live-owner authority.
use super::{required_option, Unsigned64};
use crate::app::{
    self, observations::Projection, CommandFailureReason, CommandInvocation, CommandStatus,
};
#[cfg(test)]
use crate::runtime::identity::OwnerGeneration;
use bitcoin::hashes::{sha256, Hash};
use serde::{de, Deserialize, Deserializer, Serialize};

pub(crate) mod bounds;
mod command;
pub mod screen;
pub use command::Command;
pub use screen::{InvitationDiagnostics, ReviewFacts, Screen};
mod archive;
pub use archive::{ArchiveAction, ArchiveResult};

mod diagnostic;
mod factory_setup;
#[cfg(test)]
mod fault_tests;
mod invitation;
mod local_state;
mod opening;
mod private_read;
mod session_lifecycle;
pub use diagnostic::{DiagnosticAction, DiagnosticResult};
#[cfg(test)]
pub use diagnostic::DiagnosticPageDelivery;
pub use factory_setup::{FactorySetupAction, FactorySetupResult};
pub use invitation::{InvitationAction, InvitationResult};
pub use session_lifecycle::{SessionLifecycleAction, SessionLifecycleResult};
mod public_read;
pub use opening::OpeningFacts;
pub use public_read::PublicReadResult;
mod network;
mod proposal;

pub const VERSION: u16 = 30;
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_COLLECTION_ITEMS: usize = 256;
pub const MAX_STRING_BYTES: usize = 4096;
pub const MAX_DEPTH: usize = 24;
pub const MAX_NODES: usize = 32_768;

/// A closed rejection, never arbitrary parser input, keys, paths or remote text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Malformed,
    Version,
    Identity,
    Correlation,
    Retired,
    Consumed,
    Capacity,
    Exhausted,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Size => "application message exceeds its byte bound",
            Self::Malformed => "invalid application message",
            Self::Version => "unsupported application message version",
            Self::Identity => "invalid application message identity",
            Self::Correlation => "application reply does not match its request",
            Self::Retired => "application request owner has retired",
            Self::Consumed => "application reply was already consumed",
            Self::Capacity => "application request capacity reached",
            Self::Exhausted => "application message identifiers exhausted",
        })
    }
}
impl std::error::Error for Error {}

/// Canonical public correlation label. It is not a serialized execution owner.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Label(String);
impl Label {
    pub fn new(value: String) -> Result<Self, Error> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::Identity);
        }
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<'de> Deserialize<'de> for Label {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = String::deserialize(d)?;
        Self::new(value).map_err(|_| de::Error::custom("invalid public correlation label"))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u16,
    pub channel: Label,
    pub message: Unsigned64,
    pub body: RequestBody,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum RequestBody {
    Diagnostic {
        action: DiagnosticAction,
        resources: Label,
    },
    FactorySetup {
        action: FactorySetupAction,
        resources: Label,
    },
    SessionLifecycle {
        action: SessionLifecycleAction,
        resources: Label,
        now: Unsigned64,
    },

    Invitation {
        action: InvitationAction,
        #[serde(deserialize_with = "required_option")]
        resources: Option<Label>,
        now: Unsigned64,
        budget_ms: Unsigned64,
    },

    PrivateRead {
        #[serde(with = "private_read::PrivateAction")]
        action: app::local::Action,
        now: Unsigned64,
        budget_ms: Unsigned64,
    },

    Opening {
        #[serde(with = "opening::OpeningAction")]
        action: app::local::Action,
        now: Unsigned64,
        budget_ms: Unsigned64,
    },
    PublicRead {
        #[serde(with = "public_read::PublicAction")]
        action: app::local::Action,
        now: Unsigned64,
        budget_ms: Unsigned64,
    },
    LocalState {
        #[serde(with = "local_state::StateAction")]
        action: app::local::Action,
        now: Unsigned64,
        #[serde(deserialize_with = "super::required_option")]
        budget_ms: Option<Unsigned64>,
    },
    ProposalQuery {
        #[serde(with = "proposal::Query")]
        query: app::local::ProposalQuery,
        now: Unsigned64,
    },
    Wallet {
        endpoint: String,
        #[serde(with = "network::Wallet")]
        operation: app::network::WalletOperation,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        context: Option<app::diagnostic::OperationContext>,
    },
    Relay {
        #[serde(with = "network::Relay")]
        operation: app::network::RelayOperation,
        now: Unsigned64,
    },
    /// A host-registered, single-use file reference. Never a path or descriptor.
    Archive {
        file: Label,
        action: ArchiveAction,
        now: Unsigned64,
    },
    Execute {
        operation_id: String,
        command: Command,
        // A reference into the original host's live review registry, never a
        // payment snapshot or caller-supplied review commitment.
        #[serde(deserialize_with = "required_option")]
        review: Option<Label>,
    },
    Outcome {
        operation_id: String,
    },
    Projection,
    Screen {
        #[serde(deserialize_with = "required_option")]
        selected_txid: Option<Label>,
        now: Unsigned64,
    },
    Preparation {
        operation_id: String,
    },
    Failure {
        operation_id: String,
    },
}
impl Request {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value: Self = bounds::decode(bytes, MAX_REQUEST_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        bounds::encode(self, MAX_REQUEST_BYTES)
    }
    fn validate(&self) -> Result<(), Error> {
        if !(1..=VERSION).contains(&self.version) {
            return Err(Error::Version);
        }
        if self.version < 21
            && matches!(
                self.body,
                RequestBody::Relay {
                    operation: app::network::RelayOperation::ContinuePublicInbox,
                    ..
                }
            )
        {
            return Err(Error::Version);
        }
        if self.version < 20
            && matches!(
                self.body,
                RequestBody::Relay {
                    operation: app::network::RelayOperation::ContinueSigning,
                    ..
                }
            )
        {
            return Err(Error::Version);
        }
        if let RequestBody::Diagnostic { action, .. } = &self.body {
            if self.version < 19 {
                return Err(Error::Version);
            }
            action.validate()?;
        }
        if self.version < 18 && matches!(self.body, RequestBody::FactorySetup { .. }) {
            return Err(Error::Version);
        }
        if let RequestBody::SessionLifecycle { action, .. } = &self.body {
            if self.version < 17 {
                return Err(Error::Version);
            }
            action.validate()?;
        }

        if let RequestBody::Invitation {
            action, resources, ..
        } = &self.body
        {
            if self.version < 13 {
                return Err(Error::Version);
            }
            action.validate(resources)?;
        }

        if let RequestBody::PrivateRead { action, .. } = &self.body {
            if self.version < 11 {
                return Err(Error::Version);
            }
            if !private_read::accepts(action) {
                return Err(Error::Malformed);
            }
        }

        if let RequestBody::Opening { action, .. } = &self.body {
            if self.version < 9 {
                return Err(Error::Version);
            }
            match action {
                app::local::Action::OpenProposal { txid } => {
                    Label::new(txid.clone())?;
                }
                _ => return Err(Error::Malformed),
            }
        }
        if self.version < 8 && matches!(self.body, RequestBody::PublicRead { .. }) {
            return Err(Error::Version);
        }
        if let RequestBody::PublicRead { action, .. } = &self.body {
            if !public_read::accepts(action) {
                return Err(Error::Malformed);
            }
        }
        if self.version < 7 && matches!(self.body, RequestBody::LocalState { .. }) {
            return Err(Error::Version);
        }
        if let RequestBody::LocalState {
            action, budget_ms, ..
        } = &self.body
        {
            if action.state_result_kind().is_none() || action.passive() != budget_ms.is_some() {
                return Err(Error::Malformed);
            }
        }
        if self.version < 6 && matches!(self.body, RequestBody::ProposalQuery { .. }) {
            return Err(Error::Version);
        }
        if self.version < 27
            && matches!(
                self.body,
                RequestBody::Wallet {
                    operation: app::network::WalletOperation::ReviewChain { .. },
                    ..
                }
            )
        {
            return Err(Error::Version);
        }
        if self.version < 25
            && matches!(
                &self.body,
                RequestBody::Wallet {
                    context: Some(_),
                    ..
                } | RequestBody::Wallet {
                    operation: app::network::WalletOperation::Poll,
                    ..
                }
            )
        {
            return Err(Error::Version);
        }
        if self.version < 4
            && matches!(
                self.body,
                RequestBody::Wallet { .. } | RequestBody::Relay { .. }
            )
        {
            return Err(Error::Version);
        }
        if self.version < 3 && matches!(self.body, RequestBody::Archive { .. }) {
            return Err(Error::Version);
        }
        if self.message.get() == 0 || self.channel.0.bytes().all(|b| b == b'0') {
            return Err(Error::Identity);
        }
        if self.version == 1
            && matches!(
                self.body,
                RequestBody::Screen { .. }
                    | RequestBody::Preparation { .. }
                    | RequestBody::Failure { .. }
            )
        {
            return Err(Error::Version);
        }
        match &self.body {
            RequestBody::ProposalQuery {
                query:
                    app::local::ProposalQuery::Detail { txid }
                    | app::local::ProposalQuery::Overlaps { txid, .. },
                ..
            } => {
                Label::new(txid.clone())?;
            }
            RequestBody::Execute {
                operation_id,
                command,
                review,
            } => {
                if !app::valid_operation_id(operation_id)
                    || command.needs_review() != review.is_some()
                {
                    return Err(Error::Identity);
                }
                command.validate()?;
            }
            RequestBody::Outcome { operation_id }
            | RequestBody::Preparation { operation_id }
            | RequestBody::Failure { operation_id }
                if !app::valid_operation_id(operation_id) =>
            {
                return Err(Error::Identity)
            }
            _ => {}
        }
        Ok(())
    }
    /// Correlation digest only. The native command digest still uses its
    /// existing serialization and the actual retained review commitment.
    pub fn correlation_digest(&self) -> Result<Label, Error> {
        let bytes = self.encode()?;
        let mut framed = format!("Roundtable/App/request/v{}\0", self.version).into_bytes();
        framed.extend(bytes);
        Label::new(sha256::Hash::hash(&framed).to_string())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub version: u16,
    pub channel: Label,
    pub message: Unsigned64,
    pub request: Label,
    pub body: ResponseBody,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ResponseBody {
    Diagnostic(DiagnosticResult),
    FactorySetup(FactorySetupResult),
    SessionLifecycle(SessionLifecycleResult),

    Invitation(Box<InvitationResult>),

    /// The original host has a private result. This marker contains no private
    /// value, reference or authority to obtain one, and proves no UI receipt.
    PrivateReady {},

    Opening(Box<OpeningFacts>),
    PublicRead(Box<PublicReadResult>),
    LocalState(Box<app::local::StateResult>),
    ProposalQuery(Box<app::local::ProposalQueryResult>),
    /// Correlated failure only; never a command receipt or proof of non-invocation.
    Fault(app::failure::OperationFailure),
    Wallet(Box<app::observations::Snapshot>),
    Relay(Box<app::observations::Snapshot>),
    Archive {
        file: Label,
        result: ArchiveResult,
    },
    Command {
        outcome: Outcome,
        #[serde(deserialize_with = "required_option")]
        failure: Option<Diagnostic>,
    },
    Projection(Box<Projection>),
    Screen(Screen),
    Prepared {
        operation_id: String,
        #[serde(deserialize_with = "required_option")]
        review: Option<Box<ReviewFacts>>,
    },
    Failure {
        operation_id: String,
        #[serde(deserialize_with = "required_option")]
        failure: Option<Diagnostic>,
    },
}
impl ResponseBody {
    fn any_motion(&self, matches: fn(&app::observations::Motion) -> bool) -> bool {
        use app::observations::{Projection, ProposalDetail};
        let detail = |d: &ProposalDetail| matches(&d.motion) || d.overlaps.iter().any(matches);
        let projection = |p: &Projection| {
            p.snapshot
                .motions
                .iter()
                .chain(&p.window.motions)
                .chain(&p.overview.attention)
                .any(matches)
                || p.selected_detail.as_ref().is_some_and(detail)
        };
        match self {
            Self::Wallet(s)
            | Self::Relay(s)
            | Self::Screen(Screen::Pending { snapshot: s, .. })
            | Self::Archive {
                result: ArchiveResult::Verified { snapshot: s },
                ..
            } => s.motions.iter().any(matches),
            Self::LocalState(result) => matches!(result.as_ref(),
                app::local::StateResult::Snapshot { snapshot } if snapshot.motions.iter().any(matches)),
            Self::Projection(p) | Self::Screen(Screen::Ready { projection: p, .. }) => {
                projection(p)
            }
            Self::Prepared { review, .. } => review
                .as_ref()
                .and_then(|r| r.detail.as_ref())
                .is_some_and(detail),
            Self::Opening(facts) => {
                facts.detail.as_ref().is_some_and(detail)
                    || facts
                        .review
                        .as_ref()
                        .and_then(|r| r.detail.as_ref())
                        .is_some_and(detail)
            }
            Self::ProposalQuery(result) => match result.as_ref() {
                app::local::ProposalQueryResult::Detail { detail: d } => detail(d),
                app::local::ProposalQueryResult::Page { page } => page.motions.iter().any(matches),
                app::local::ProposalQueryResult::Window { window } => {
                    window.motions.iter().any(matches)
                }
            },
            _ => false,
        }
    }

    fn wallet_snapshot(&self) -> Option<&app::observations::Snapshot> {
        use app::local::StateResult;
        match self {
            Self::Wallet(s)
            | Self::Relay(s)
            | Self::Screen(Screen::Pending { snapshot: s, .. })
            | Self::Archive {
                result: ArchiveResult::Verified { snapshot: s },
                ..
            } => Some(s.as_ref()),
            Self::LocalState(s) => match s.as_ref() {
                StateResult::Snapshot { snapshot } => Some(snapshot),
                _ => None,
            },
            Self::Projection(p) | Self::Screen(Screen::Ready { projection: p, .. }) => {
                Some(&p.snapshot)
            }
            _ => None,
        }
    }

    fn has_payment_display_update(&self) -> bool {
        let snapshot = self.wallet_snapshot();
        let review = match self {
            Self::Opening(facts) => facts.review.as_ref(),
            Self::Prepared { review, .. } => review.as_deref(),
            _ => None,
        };
        matches!(self, Self::Command {outcome, ..} if outcome.status == CommandStatus::DeclineNotSaved)
            || snapshot.is_some_and(|s| {
                s.transactions
                    .iter()
                    .any(|tx| tx.self_transfer_sat.is_some() || tx.first_seen.is_some())
            })
            || review.is_some_and(|r| r.payment.self_transfer_sat.is_some())
            || self.any_motion(|m| {
                m.payment
                    .as_ref()
                    .is_some_and(|p| p.self_transfer_sat.is_some())
            })
    }

    fn has_unknown_contribution(&self) -> bool {
        use app::observations::{OwnContribution, ProposalDetail};
        let unknown = |detail: &ProposalDetail| {
            detail
                .member_decisions
                .iter()
                .any(|d| d.own_contribution == OwnContribution::Unknown)
        };
        match self {
            Self::Projection(p) | Self::Screen(Screen::Ready { projection: p, .. }) => {
                p.selected_detail.as_ref().is_some_and(unknown)
            }
            Self::Prepared { review, .. } => review
                .as_ref()
                .and_then(|r| r.detail.as_ref())
                .is_some_and(unknown),
            Self::Opening(facts) => {
                facts.detail.as_ref().is_some_and(unknown)
                    || facts
                        .review
                        .as_ref()
                        .and_then(|r| r.detail.as_ref())
                        .is_some_and(unknown)
            }
            Self::ProposalQuery(result) => matches!(result.as_ref(),
                app::local::ProposalQueryResult::Detail { detail } if unknown(detail)),
            _ => false,
        }
    }
}

impl Response {
    /// Builds a detached reply. The producer must finish the original native
    /// operation/read and obtain its actual saved facts before calling this.
    pub fn for_request(request: &Request, body: ResponseBody) -> Result<Self, Error> {
        let response = Self {
            version: request.version,
            channel: request.channel.clone(),
            message: request.message,
            request: request.correlation_digest()?,
            body,
        };
        response.matches(request)?;
        Ok(response)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let value: Self = bounds::decode(bytes, MAX_RESPONSE_BYTES)?;
        value.validate()?;
        Ok(value)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        bounds::encode(self, MAX_RESPONSE_BYTES)
    }
    fn validate(&self) -> Result<(), Error> {
        if !(1..=VERSION).contains(&self.version) {
            return Err(Error::Version);
        }
        if self.version < 30
            && matches!(&self.body, ResponseBody::Command { outcome, .. } if outcome.status == CommandStatus::ApprovalNotSaved)
        {
            return Err(Error::Version);
        }
        if self.version < 29
            && self.body.wallet_snapshot().is_some_and(|s| {
                s.transactions
                    .iter()
                    .any(|tx| tx.recipient_address.is_some())
            })
        {
            return Err(Error::Version);
        }
        if self.version < 28 && self.body.has_payment_display_update() {
            return Err(Error::Version);
        }
        if self.version < 26
            && self.body.any_motion(|m| {
                use app::observations::TallyWorkState::Verifying;
                m.tally.as_ref().is_some_and(|t| {
                    t.work == Verifying || t.sessions.iter().any(|s| s.state == Verifying)
                })
            })
        {
            return Err(Error::Version);
        }
        if self.version < 25 {
            use app::CommandFailureReason::*;
            if matches!(&self.body, ResponseBody::Failure { failure: Some(f), .. } | ResponseBody::Command { failure: Some(f), .. } if matches!(f.reason,
                RecipientEncoding | RecipientNetwork | SignetRecipientNetwork | RecipientType | PaymentAmount | DustAmount | FeeRate))
            {
                return Err(Error::Version);
            }
        }
        if self.version < 24
            && self
                .body
                .any_motion(|m| m.tally.as_ref().is_some_and(|t| t.can_review_replacement))
        {
            return Err(Error::Version);
        }
        if self.version < 23
            && self
                .body
                .any_motion(|m| m.phase == app::observations::MotionPhase::DeclinedHere)
        {
            return Err(Error::Version);
        }
        if self.version < 22 && self.body.has_unknown_contribution() {
            return Err(Error::Version);
        }
        if let ResponseBody::Diagnostic(result) = &self.body {
            if self.version < 19 {
                return Err(Error::Version);
            }
            result.validate()?;
        }
        if self.version < 18 && matches!(self.body, ResponseBody::FactorySetup(_)) {
            return Err(Error::Version);
        }
        if self.version < 17 && matches!(self.body, ResponseBody::SessionLifecycle(_)) {
            return Err(Error::Version);
        }

        if self.version < 13 && matches!(self.body, ResponseBody::Invitation(_)) {
            return Err(Error::Version);
        }

        if self.version < 11 && matches!(self.body, ResponseBody::PrivateReady {}) {
            return Err(Error::Version);
        }

        if self.version < 9 && matches!(self.body, ResponseBody::Opening(_)) {
            return Err(Error::Version);
        }
        if self.version < 8 && matches!(self.body, ResponseBody::PublicRead(_)) {
            return Err(Error::Version);
        }
        if self.version < 7 && matches!(self.body, ResponseBody::LocalState(_)) {
            return Err(Error::Version);
        }
        if self.version < 6 && matches!(self.body, ResponseBody::ProposalQuery(_)) {
            return Err(Error::Version);
        }
        if self.version < 5 && matches!(self.body, ResponseBody::Fault(_)) {
            return Err(Error::Version);
        }
        if self.version < 4 && matches!(self.body, ResponseBody::Wallet(_) | ResponseBody::Relay(_))
        {
            return Err(Error::Version);
        }
        if self.version < 3 && matches!(self.body, ResponseBody::Archive { .. }) {
            return Err(Error::Version);
        }
        if self.message.get() == 0 || self.channel.0.bytes().all(|b| b == b'0') {
            return Err(Error::Identity);
        }
        if self.version == 1
            && matches!(
                self.body,
                ResponseBody::Screen(_)
                    | ResponseBody::Prepared { .. }
                    | ResponseBody::Failure { .. }
            )
        {
            return Err(Error::Version);
        }
        match &self.body {
            ResponseBody::Opening(opened) => opened.validate()?,
            ResponseBody::Screen(screen) => screen.validate()?,
            ResponseBody::Prepared { operation_id, .. }
            | ResponseBody::Failure { operation_id, .. }
                if !app::valid_operation_id(operation_id) =>
            {
                return Err(Error::Identity)
            }
            _ => {}
        }
        if let ResponseBody::Command { outcome, .. } = &self.body {
            if !app::valid_operation_id(&outcome.operation_id) {
                return Err(Error::Identity);
            }
            if let Some(txid) = &outcome.txid {
                if txid.len() != 64 {
                    return Err(Error::Identity);
                }
                Label::new(txid.clone())?;
            }
        }
        Ok(())
    }
    fn matches(&self, request: &Request) -> Result<(), Error> {
        self.validate()?;
        if self.version != request.version
            || self.channel != request.channel
            || self.message != request.message
            || self.request != request.correlation_digest()?
        {
            return Err(Error::Correlation);
        }
        match (&request.body, &self.body) {
            (_, ResponseBody::Fault(_)) => Ok(()),
            (RequestBody::Diagnostic { action, .. }, ResponseBody::Diagnostic(result))
                if action.matches(result, &self.request) =>
            {
                Ok(())
            }
            (RequestBody::FactorySetup { action, .. }, ResponseBody::FactorySetup(result))
                if action.matches(result) =>
            {
                Ok(())
            }
            (
                RequestBody::SessionLifecycle { action, .. },
                ResponseBody::SessionLifecycle(result),
            ) if action.matches(result) => Ok(()),

            (RequestBody::Invitation { action, .. }, ResponseBody::Invitation(result))
                if action.matches(result) =>
            {
                Ok(())
            }

            (RequestBody::PrivateRead { action, .. }, ResponseBody::PrivateReady {})
                if private_read::accepts(action) =>
            {
                Ok(())
            }

            (RequestBody::Opening { action, .. }, ResponseBody::Opening(opened))
                if opened.matches(action) =>
            {
                Ok(())
            }
            (RequestBody::PublicRead { action, .. }, ResponseBody::PublicRead(result))
                if result.matches(action) =>
            {
                Ok(())
            }
            (RequestBody::LocalState { action, .. }, ResponseBody::LocalState(result))
                if action.state_matches(result) =>
            {
                Ok(())
            }
            (RequestBody::ProposalQuery { query, .. }, ResponseBody::ProposalQuery(result))
                if query.matches(result) =>
            {
                Ok(())
            }
            (RequestBody::Wallet { .. }, ResponseBody::Wallet(_))
            | (RequestBody::Relay { .. }, ResponseBody::Relay(_)) => Ok(()),
            (
                RequestBody::Archive { file, action, .. },
                ResponseBody::Archive {
                    file: returned,
                    result,
                },
            ) if file == returned && action.matches(result) => Ok(()),
            (RequestBody::Projection, ResponseBody::Projection(_)) => Ok(()),
            (RequestBody::Screen { .. }, ResponseBody::Screen(_)) => Ok(()),
            (
                RequestBody::Preparation { operation_id },
                ResponseBody::Prepared {
                    operation_id: returned,
                    ..
                },
            )
            | (
                RequestBody::Failure { operation_id },
                ResponseBody::Failure {
                    operation_id: returned,
                    ..
                },
            ) if operation_id == returned => Ok(()),
            (
                RequestBody::Execute { operation_id, .. } | RequestBody::Outcome { operation_id },
                ResponseBody::Command { outcome, .. },
            ) if *operation_id == outcome.operation_id => Ok(()),
            _ => Err(Error::Correlation),
        }
    }
}

/// One volatile exchange for one original native owner and fresh channel.
/// The host allocates the channel with secure entropy and never reconstructs this
/// registry from a saved envelope. No worker, dispatch or invocation occurs here.
#[cfg(test)]
pub struct Exchange {
    channel: Label,
    owner: OwnerGeneration,
    next: u64,
    pending: std::collections::BTreeMap<u64, Pending>,
    retired: bool,
}
#[cfg(test)]
pub const MAX_PENDING_REQUESTS: usize = 64;
#[cfg(test)]
impl Exchange {
    pub fn new(channel: Label, owner: OwnerGeneration) -> Result<Self, Error> {
        if channel.0.bytes().all(|b| b == b'0') {
            return Err(Error::Identity);
        }
        Ok(Self {
            channel,
            owner,
            next: 1,
            pending: Default::default(),
            retired: false,
        })
    }
    pub fn issue(&mut self, body: RequestBody) -> Result<Request, Error> {
        if self.retired {
            return Err(Error::Retired);
        }
        if self.next == 0 {
            return Err(Error::Exhausted);
        }
        if self.pending.len() >= MAX_PENDING_REQUESTS {
            return Err(Error::Capacity);
        }
        let request = Request {
            version: VERSION,
            channel: self.channel.clone(),
            message: Unsigned64::new(self.next),
            body,
        };
        request.encode()?; // Bound every caller-owned field before retaining a copy.
        let pending = Pending::new(request.clone(), self.owner)?;
        self.pending.insert(self.next, pending);
        self.next = self.next.checked_add(1).unwrap_or(0);
        Ok(request)
    }
    /// Retiring this delivery registry does not cancel or undo an invoked
    /// wallet operation. Its original host must still drain and reconcile it.
    pub fn retire(&mut self) {
        self.retired = true;
    }
    pub fn accept(
        &mut self,
        response: Response,
        current_owner: OwnerGeneration,
    ) -> Result<ResponseBody, Error> {
        if current_owner != self.owner {
            self.retire();
        }
        if self.retired {
            return Err(Error::Retired);
        }
        let message = response.message.get();
        let pending = self.pending.get_mut(&message).ok_or(Error::Correlation)?;
        let body = pending.accept(response, current_owner)?;
        self.pending.remove(&message);
        Ok(body)
    }
}

/// Volatile reply-delivery tracker. Neither Clone nor Deserialize; a restored
/// envelope cannot recreate it. The host still checks its live token/deadline
/// and retains invoked native work until completion, including after cancel.
#[cfg(test)]
struct Pending {
    request: Request,
    owner: OwnerGeneration,
    retired: bool,
    consumed: bool,
}
#[cfg(test)]
impl Pending {
    pub fn new(request: Request, owner: OwnerGeneration) -> Result<Self, Error> {
        request.encode()?;
        Ok(Self {
            request,
            owner,
            retired: false,
            consumed: false,
        })
    }
    pub fn retire(&mut self) {
        self.retired = true;
    }
    pub fn accept(
        &mut self,
        response: Response,
        current_owner: OwnerGeneration,
    ) -> Result<ResponseBody, Error> {
        if self.owner != current_owner {
            self.retire();
        }
        if self.retired {
            return Err(Error::Retired);
        }
        if self.consumed {
            return Err(Error::Consumed);
        }
        response.encode()?;
        response.matches(&self.request)?;
        // Applying or displaying the detached result can fail. Consuming it
        // first never authorizes redispatch of the original command.
        self.consumed = true;
        Ok(response.body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Outcome {
    pub operation_id: String,
    pub status: CommandStatus,
    #[serde(deserialize_with = "required_option")]
    pub txid: Option<String>,
    pub refresh_pending: bool,
    #[serde(with = "super::optional_u64")]
    pub execution_generation: Option<u64>,
    pub invocation: CommandInvocation,
    #[serde(deserialize_with = "required_option")]
    pub signed: Option<bool>,
}
impl From<app::CommandOutcome> for Outcome {
    fn from(v: app::CommandOutcome) -> Self {
        Self {
            operation_id: v.operation_id,
            status: v.status,
            txid: v.txid,
            refresh_pending: v.refresh_pending,
            execution_generation: v.execution_generation,
            invocation: v.invocation,
            signed: v.signed,
        }
    }
}
impl From<Outcome> for app::CommandOutcome {
    fn from(v: Outcome) -> Self {
        Self {
            operation_id: v.operation_id,
            status: v.status,
            txid: v.txid,
            refresh_pending: v.refresh_pending,
            execution_generation: v.execution_generation,
            invocation: v.invocation,
            signed: v.signed,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DiagnosticStage {
    Command,
    SyncWallet,
    WalletOpen,
    ReservedInputs,
    BuildCandidate,
    CommitCandidate,
    ReviewPayment,
    PaymentProjection,
    ProjectMotions,
    Review,
    Approve,
    Musig2,
    Frost,
    Unknown,
}
impl DiagnosticStage {
    pub fn from_code(code: &str) -> Self {
        match code {
            "command" => Self::Command,
            "sync_wallet" => Self::SyncWallet,
            "wallet_open" => Self::WalletOpen,
            "reserved_inputs" => Self::ReservedInputs,
            "build_candidate" => Self::BuildCandidate,
            "commit_candidate" => Self::CommitCandidate,
            "review_payment" => Self::ReviewPayment,
            "payment_projection" => Self::PaymentProjection,
            "project_motions" => Self::ProjectMotions,
            "review" => Self::Review,
            "approve" => Self::Approve,
            "musig2" => Self::Musig2,
            "frost" => Self::Frost,
            _ => Self::Unknown,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub reason: CommandFailureReason,
    pub stage: DiagnosticStage,
}
impl From<app::CommandFailure> for Diagnostic {
    fn from(v: app::CommandFailure) -> Self {
        Self {
            reason: v.reason,
            stage: DiagnosticStage::from_code(&v.stage),
        }
    }
}
#[cfg(test)]
mod tests;
