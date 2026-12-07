//! Native host for the portable application-response state machine.
use super::{memory::Reservation, policy, HubError};
use crate::runtime::NativeClock;
use crate::socket::{
    grammar::{self, RelayMessage, SubscriptionId},
    seams::request_digest,
};
use bitcoin::hex::DisplayHex;
use crate::elapsed::Deadline as NativeDeadline;
use roundtable_core::runtime::{
    nostr::{
        self,
        probe::{ApplicationProbe, Outcome, Reply},
    },
    time::Moment,
};
use std::sync::Arc;

pub(super) struct Probe {
    pub id: SubscriptionId,
    core: ApplicationProbe,
    clock: NativeClock,
    pub expires: NativeDeadline,
    _credit: Arc<Reservation>,
}
impl Probe {
    pub fn new(
        credit: Arc<Reservation>,
        lifetime: std::time::Duration,
    ) -> Result<(Self, Vec<u8>, nostr::SendTicket), HubError> {
        let expires = NativeDeadline::after(lifetime).map_err(|_| HubError::Timeout)?;
        let mut random = [0; 48];
        crate::entropy::fill(&mut random).map_err(|_| HubError::Io)?;
        let seed: [u8; 16] = random[..16].try_into().expect("fixed seed");
        let id = SubscriptionId::from_random(seed);
        let event = random[16..].to_lower_hex_string();
        let bytes = grammar::build_req(id, &format!("{{\"ids\":[\"{event}\"],\"limit\":1}}"));
        let key = nostr::RequestKey::new(
            nostr::ConnectionToken::new(),
            nostr::OwnerToken::new(),
            crate::socket::seams::request_identity(id),
            request_digest(&bytes),
            nostr::Purpose::Keepalive,
        );
        let (evidence, ticket) = nostr::SendEvidence::new(key, nostr::EvidenceClass::LocalFlushed);
        let mut clock = NativeClock::new().map_err(|_| HubError::Io)?;
        let core = ApplicationProbe::new(
            evidence,
            clock.deadline_at(expires).map_err(|_| HubError::Timeout)?,
        );
        Ok((
            Self {
                id,
                core,
                clock,
                expires,
                _credit: credit,
            },
            bytes,
            ticket,
        ))
    }
    pub fn check_deadline(&mut self) -> Result<(), HubError> {
        self.core
            .check_deadline(sample(&mut self.clock)?)
            .map_err(map_error)
    }
    pub fn progress(&mut self) -> Result<Outcome, HubError> {
        self.core
            .progress(sample(&mut self.clock)?)
            .map_err(map_error)
    }
    /// Probe traffic is consumed before ordinary owner/history routing. Only
    /// these exact IDs are ours; NOTICE/AUTH remain on the normal bounded path.
    pub fn receive(&mut self, message: &RelayMessage) -> Result<bool, HubError> {
        let reply = match message {
            RelayMessage::Event { subscription, .. } if *subscription == self.id => {
                Some(Reply::Event)
            }
            RelayMessage::Eose(end) if end.subscription == self.id => {
                Some(if end.auth { Reply::Refused } else { Reply::End })
            }
            RelayMessage::Closed(id) | RelayMessage::ClosedAuthRequired(id) if *id == self.id => {
                Some(Reply::Refused)
            }
            _ => None,
        };
        if let Some(reply) = reply {
            self.core
                .receive(reply, sample(&mut self.clock)?)
                .map_err(map_error)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
    pub fn close_deadline(&self) -> NativeDeadline {
        self.expires.intersect(
            NativeDeadline::after(policy::CONTROL_FLUSH)
                .unwrap_or_else(|_| NativeDeadline::expired()),
        )
    }
}
fn sample(clock: &mut NativeClock) -> Result<Moment, HubError> {
    clock
        .sample()
        .map(|s| s.monotonic)
        .map_err(|_| HubError::Timeout)
}
fn map_error(error: nostr::probe::Error) -> HubError {
    match error {
        nostr::probe::Error::Deadline => HubError::Timeout,
        nostr::probe::Error::Evidence => HubError::Protocol,
        nostr::probe::Error::Limit => HubError::Capacity,
    }
}
