//! Adapter from bounded synchronous reducer turns to the asynchronous hub.
//! No method waits for a socket, flush, callback, DNS lookup or table lock.

use super::{
    policy, Authority, HubError, ScopePort, SharedRelayHub, WriteClass, WritePermit, WriteTicket,
};
use crate::elapsed::Deadline as NativeDeadline;
use crate::socket::{
    grammar::SubscriptionId,
    seams::{
        ControlWrite, Deadline, LinkDiagnostic, LinkError, LinkFailureKind, LinkPhase, LinkStep,
        RelayLink,
    },
};
use std::collections::VecDeque;

struct Pending {
    ticket: WriteTicket,
    control: Option<ControlWrite>,
}

pub(crate) struct SharedLink {
    port: ScopePort,
    pending: VecDeque<Pending>,
    diagnostic: Option<LinkDiagnostic>,
    pending_failure: Option<LinkError>,
}
impl SharedLink {
    pub fn attach(url: &str, authority: Authority) -> Result<Self, HubError> {
        let port = SharedRelayHub::process()?.attach(url, authority)?;
        Ok(Self {
            port,
            pending: VecDeque::new(),
            diagnostic: None,
            pending_failure: None,
        })
    }
    #[cfg(test)]
    pub(crate) fn from_port(port: ScopePort) -> Self {
        Self {
            port,
            pending: VecDeque::new(),
            diagnostic: None,
            pending_failure: None,
        }
    }
    fn error(&mut self, error: HubError) -> LinkError {
        let kind = match error {
            HubError::Deferred => LinkFailureKind::Unavailable,
            HubError::Capacity => LinkFailureKind::Limit,
            HubError::Revoked => LinkFailureKind::Unavailable,
            HubError::Closed => LinkFailureKind::Closed,
            HubError::Timeout => LinkFailureKind::Timeout,
            HubError::Protocol => LinkFailureKind::Protocol,
            HubError::Configuration | HubError::Io => LinkFailureKind::Failed,
        };
        self.diagnostic = Some(LinkDiagnostic {
            phase: LinkPhase::Read,
            kind,
        });
        match error {
            HubError::Deferred | HubError::Capacity => LinkError::Deferred,
            HubError::Revoked => LinkError::Canceled,
            HubError::Closed => LinkError::Closed,
            HubError::Protocol | HubError::Configuration => LinkError::Refused,
            _ => LinkError::Broken,
        }
    }
}
impl RelayLink for SharedLink {
    fn request_tracked(
        &mut self,
        message: &[u8],
        purpose: crate::socket::seams::RequestPurpose,
        deadline: Deadline,
        evidence: crate::socket::seams::evidence::SendTicket,
    ) -> Result<(), LinkError> {
        if deadline.is_expired() || self.pending.len() >= policy::OWNER_ENTRIES {
            return Err(LinkError::Deferred);
        }
        crate::socket::seams::validate_tracked_send(message, Some(purpose), &evidence)?;
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| LinkError::Refused)?;
        let id = value
            .get(1)
            .and_then(|v| v.as_str())
            .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
            .ok_or(LinkError::Refused)?;
        let ticket = self
            .port
            .control_tracked(message, deadline.bound(), Some(purpose), evidence)
            .map_err(|error| self.error(error))?;
        self.pending.push_back(Pending {
            ticket,
            control: Some(ControlWrite::Request(id)),
        });
        Ok(())
    }
    fn authentication_tracked(
        &mut self,
        message: &[u8],
        deadline: Deadline,
        evidence: crate::socket::seams::evidence::SendTicket,
    ) -> Result<(), LinkError> {
        if deadline.is_expired() || self.pending.len() >= policy::OWNER_ENTRIES {
            return Err(LinkError::Deferred);
        }
        crate::socket::seams::validate_tracked_send(message, None, &evidence)?;
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| LinkError::Refused)?;
        let id = value
            .get(1)
            .and_then(|v| v.get("id"))
            .and_then(|v| v.as_str())
            .and_then(|id| crate::socket::hex::decode_32(id.as_bytes()))
            .ok_or(LinkError::Refused)?;
        let ticket = self
            .port
            .control_tracked(message, deadline.bound(), None, evidence)
            .map_err(|error| self.error(error))?;
        self.pending.push_back(Pending {
            ticket,
            control: Some(ControlWrite::Authentication(id)),
        });
        Ok(())
    }
    fn observation_authority(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::socket::seams::ObservationAuthority>> {
        self.port.observation_authority()
    }

    fn seal_ingress(&mut self) {
        self.port.seal_ingress();
        self.pending.clear();
        self.pending_failure = None;
    }
    fn ingress_drained(&self) -> bool {
        self.port.ingress_drained()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn test_queued_eose(&self, id: SubscriptionId) -> Option<bool> {
        self.port.test_queued_eose(id)
    }
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        self.port.capture_observation_prefix()
    }
    fn supports_observation_prefix(&self) -> bool {
        true
    }
    fn observation_prefix_drained(&self, token: u64) -> bool {
        self.port.observation_prefix_drained(token)
    }
    fn release_observation_prefix(&mut self, token: u64) {
        self.port.release_observation_prefix(token);
    }

    fn request(
        &mut self,
        message: &[u8],
        purpose: crate::socket::seams::RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        let expired = deadline.is_expired();
        if expired || self.pending.len() >= policy::OWNER_ENTRIES {
            #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!(
                    "Tally local REQ deferred purpose={purpose:?} deadline_expired={expired} pending={}",
                    self.pending.len()
                );
            }
            return Err(LinkError::Deferred);
        }
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| LinkError::Refused)?;
        let id = value
            .get(1)
            .and_then(|v| v.as_str())
            .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
            .ok_or(LinkError::Refused)?;
        let ticket = self
            .port
            .control_request(
                message,
                if purpose == crate::socket::seams::RequestPurpose::Observation {
                    deadline.bound()
                } else {
                    NativeDeadline::after(std::time::Duration::from_secs(300))
                        .map_err(|_| LinkError::Broken)?
                },
                purpose,
            )
            .map_err(|error| {
                #[cfg(any(any(test, feature = "test-support"), debug_assertions))]
                if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                    eprintln!(
                        "Tally local REQ rejected id={id:?} purpose={purpose:?} error={error:?}"
                    );
                }
                self.error(error)
            })?;
        self.pending.push_back(Pending {
            ticket,
            control: Some(ControlWrite::Request(id)),
        });
        Ok(())
    }
    fn set_identity(&mut self, identity: [u8; 32]) -> Result<(), LinkError> {
        self.port
            .set_identity(identity)
            .map_err(|error| self.error(error))
    }
    fn authentication_request(&mut self, challenge: &str) -> Result<super::AuthRequest, LinkError> {
        self.port
            .authentication_request(challenge)
            .map_err(|error| self.error(error))
    }
    fn authentication_required(&mut self) {
        self.port.authentication_required();
    }
    fn asynchronous(&self) -> bool {
        true
    }
    fn control_pending(&self) -> bool {
        self.pending.iter().any(|pending| pending.control.is_some())
    }
    fn authentication_url(&self) -> Option<&str> {
        Some(self.port.authentication_url())
    }
    fn connection_id(&self) -> Option<u64> {
        self.port.connection_id()
    }
    fn diagnostic(&self) -> Option<LinkDiagnostic> {
        self.diagnostic
    }
    fn offer_write_permit(
        &self,
        event: [u8; 32],
        identity: [u8; 32],
        carrier: Authority,
        class: WriteClass,
        expires: NativeDeadline,
    ) -> Option<WritePermit> {
        self.port
            .offer_publication(event, identity, carrier, class, expires)
    }
    fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: WritePermit,
        _: Deadline,
    ) -> Result<(), LinkError> {
        let ticket = self
            .port
            .publish(event, permit)
            .map_err(|error| self.error(error))?;
        self.pending.push_back(Pending {
            ticket,
            control: None,
        });
        Ok(())
    }
    fn send(&mut self, message: &[u8], deadline: Deadline) -> Result<(), LinkError> {
        if deadline.is_expired() {
            return Err(LinkError::Deferred);
        }
        if self.pending.len() >= policy::OWNER_ENTRIES {
            return Err(LinkError::Deferred);
        }
        let value: serde_json::Value =
            serde_json::from_slice(message).map_err(|_| LinkError::Refused)?;
        let control = match value.get(0).and_then(|v| v.as_str()) {
            Some("REQ") => ControlWrite::Request(
                value
                    .get(1)
                    .and_then(|v| v.as_str())
                    .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
                    .ok_or(LinkError::Refused)?,
            ),
            Some("CLOSE") => ControlWrite::Close(
                value
                    .get(1)
                    .and_then(|v| v.as_str())
                    .and_then(|id| SubscriptionId::from_wire(id.as_bytes()))
                    .ok_or(LinkError::Refused)?,
            ),
            Some("AUTH") => ControlWrite::Authentication(
                value
                    .get(1)
                    .and_then(|v| v.get("id"))
                    .and_then(|v| v.as_str())
                    .and_then(|id| crate::socket::hex::decode_32(id.as_bytes()))
                    .ok_or(LinkError::Refused)?,
            ),
            _ => return Err(LinkError::Refused), // EVENT must carry durable authority.
        };
        if let ControlWrite::Close(id) = control {
            self.pending.retain(|pending| {
                if pending.control == Some(ControlWrite::Request(id)) {
                    pending.ticket.cancel();
                    // Revocation shares the actor's handoff gate. Read the
                    // start witness only after revocation: a queued request
                    // can no longer start, while an already started request
                    // must retain its eventual flush result. EOSE can arrive
                    // before the actor delivers that local Written receipt.
                    pending.ticket.first_started_at().is_some()
                } else {
                    true
                }
            });
        }
        // Reducer turn deadlines bound local work only. Actual control flushes
        // have their own five-second deadline once the actor admits them.
        let ticket = self
            .port
            .control(
                message,
                NativeDeadline::after(std::time::Duration::from_secs(300))
                    .map_err(|_| LinkError::Broken)?,
            )
            .map_err(|error| self.error(error))?;
        self.pending.push_back(Pending {
            ticket,
            control: Some(control),
        });
        Ok(())
    }
    fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
        for _ in 0..self.pending.len() {
            let pending = self.pending.pop_front().expect("bounded pending queue");
            match pending.ticket.try_complete() {
                Ok(None) => self.pending.push_back(pending),
                Ok(Some(())) => {
                    if let Some(control) = pending.control {
                        // A successful local result without its actual flush
                        // time cannot establish when this request was written.
                        let at = pending.ticket.first_flushed_at().ok_or(LinkError::Broken)?;
                        return Ok(LinkStep::Written(control, at));
                    }
                }
                Err(HubError::Revoked) if self.port.is_current() => {
                    if pending.control.is_some() {
                        return Ok(LinkStep::Lagged);
                    }
                }
                Err(HubError::Deferred | HubError::Capacity) => {
                    if pending.control.is_some() {
                        return Ok(LinkStep::Lagged);
                    }
                }
                Err(error) => {
                    self.pending_failure = Some(self.error(error));
                    break;
                }
            }
        }
        if let Some(id) = self.port.retired_subscription() {
            return Ok(LinkStep::Retired(id));
        }
        match self.port.drain(1) {
            Ok(mut incoming) => match incoming.pop() {
                Some(message) => Ok(LinkStep::CreditedMessage(message)),
                None => self.pending_failure.take().map_or(Ok(LinkStep::Quiet), Err),
            },
            Err(HubError::Deferred) => Ok(LinkStep::Quiet),
            Err(HubError::Capacity) => Ok(LinkStep::Lagged),
            Err(error) => Err(self.error(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn nostr_tracked_request_keeps_deadline_while_waiting_for_upgrade() {
        use crate::socket::{
            grammar,
            seams::{evidence::*, request_digest, request_identity, RequestPurpose},
        };
        use std::sync::mpsc;
        use tokio_tungstenite::tungstenite::{self, Message};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (release, held) = mpsc::sync_channel(1);
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            loop {
                match socket.read() {
                    Ok(Message::Text(_)) => panic!("expired tracked REQ reached the socket"),
                    Ok(Message::Ping(_)) => {
                        socket.flush().unwrap();
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
        });
        let hub = SharedRelayHub::isolated().unwrap();
        let mut link = SharedLink::from_port(hub.attach(&url, Authority::adopted()).unwrap());
        let id = SubscriptionId::from_random([91; 16]);
        let bytes = grammar::build_req(id, r#"{"limit":1}"#);
        let key = RequestKey::new(
            ConnectionToken::new(),
            OwnerToken::new(),
            request_identity(id),
            request_digest(&bytes),
            Purpose::Interactive,
        );
        let (evidence, ticket) = SendEvidence::new(key, EvidenceClass::LocalFlushed);
        link.request_tracked(
            &bytes,
            RequestPurpose::Interactive,
            Deadline::after(Duration::from_millis(50)),
            ticket,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
        let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
        loop {
            assert!(until.remaining().is_ok());
            match link.step(Deadline::from_bound(until)) {
                Err(_) | Ok(LinkStep::Lagged) => break,
                Ok(LinkStep::Written(..)) => panic!("expired queue produced a flush"),
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        assert_eq!(evidence.response(evidence.key()), Err(Error::NotAdmitted));
        hub.revoke();
        peer.join().unwrap();
    }

    #[test]
    fn foreground_request_keeps_deadline_while_waiting_for_upgrade() {
        use crate::socket::{grammar, seams::RequestPurpose};
        use std::sync::mpsc;
        use tokio_tungstenite::tungstenite::{self, Message};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("ws://{}", listener.local_addr().unwrap());
        let (release, held) = mpsc::sync_channel(1);
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut socket = tungstenite::accept(stream).unwrap();
            loop {
                match socket.read() {
                    Ok(Message::Text(_)) => panic!("expired tracked REQ reached the socket"),
                    Ok(Message::Ping(_)) => {
                        socket.flush().unwrap();
                    }
                    Ok(Message::Close(_)) | Err(_) => break,
                    _ => {}
                }
            }
        });
        let hub = SharedRelayHub::isolated().unwrap();
        let mut link = SharedLink::from_port(hub.attach(&url, Authority::adopted()).unwrap());
        let id = SubscriptionId::from_random([91; 16]);
        let bytes = grammar::build_req(id, r#"{"limit":1}"#);
        link.request(
            &bytes,
            RequestPurpose::Observation,
            Deadline::after(Duration::from_millis(50)),
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        release.send(()).unwrap();
        let until = crate::elapsed::Deadline::after(Duration::from_secs(3)).unwrap();
        loop {
            assert!(until.remaining().is_ok());
            match link.step(Deadline::from_bound(until)) {
                Err(_) | Ok(LinkStep::Lagged) => break,
                Ok(LinkStep::Written(..)) => panic!("expired queue produced a flush"),
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        hub.revoke();
        peer.join().unwrap();
    }

    fn missing_flush_receipt(started: bool) {
        let hub = SharedRelayHub::isolated().unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let mut link = SharedLink::from_port(port);
        let id = SubscriptionId::from_random([75; 16]);
        let (ticket, completion, _) = WriteTicket::controlled_test_ticket(started);
        assert!(ticket.first_flushed_at().is_none());
        link.pending.push_back(Pending {
            ticket,
            control: Some(ControlWrite::Request(id)),
        });
        hub.revoke();
        completion.send(Ok(())).unwrap();
        assert!(matches!(
            link.step(Deadline::after(Duration::from_secs(1))),
            Err(LinkError::Broken)
        ));
    }

    #[test]
    fn success_without_started_or_flushed_time_is_not_written_evidence() {
        missing_flush_receipt(false);
    }

    #[test]
    fn success_without_flushed_time_is_not_written_evidence() {
        missing_flush_receipt(true);
    }

    #[test]
    fn delayed_control_receipt_preserves_the_real_flush_time() {
        let hub = SharedRelayHub::isolated().unwrap();
        let port = hub
            .attach("ws://127.0.0.1:9", Authority::adopted())
            .unwrap();
        let mut link = SharedLink::from_port(port);
        let id = SubscriptionId::from_random([76; 16]);
        let (ticket, completion, _) = WriteTicket::controlled_test_ticket(true);
        let flushed = ticket.controlled_test_flush();
        link.pending.push_back(Pending {
            ticket,
            control: Some(ControlWrite::Request(id)),
        });
        hub.revoke();
        completion.send(Ok(())).unwrap();
        // Delaying local receipt consumption must not create a newer time.
        std::thread::sleep(Duration::from_millis(10));
        let step = link.step(Deadline::after(Duration::from_secs(1))).unwrap();
        assert!(
            matches!(step, LinkStep::Written(ControlWrite::Request(written), at) if written == id && at == flushed)
        );
    }

    #[test]
    fn closing_a_request_retains_its_started_flush_receipt_but_cancels_queued_work() {
        for started in [false, true] {
            let hub = SharedRelayHub::isolated().unwrap();
            let port = hub
                .attach("ws://127.0.0.1:9", Authority::adopted())
                .unwrap();
            let mut link = SharedLink::from_port(port);
            let id = SubscriptionId::from_random([74; 16]);
            let (ticket, completion, canceled) = WriteTicket::controlled_test_ticket(started);
            link.pending.push_back(Pending {
                ticket,
                control: Some(ControlWrite::Request(id)),
            });
            // Isolate the adapter receipt ordering from unrelated socket I/O.
            // CLOSE performs local cancellation even when its transport is gone.
            hub.revoke();
            let _ = link.send(
                &crate::socket::grammar::build_close(id),
                Deadline::after(Duration::from_secs(1)),
            );
            assert!(!canceled.is_current());
            assert_eq!(link.pending.len(), usize::from(started));
            if started {
                // The actor completes its actual flush after CLOSE; the
                // adapter may then report that retained receipt.
                link.pending.front().unwrap().ticket.controlled_test_flush();
                completion.send(Ok(())).unwrap();
                assert!(matches!(link.step(Deadline::after(Duration::from_secs(1))),
                    Ok(LinkStep::Written(ControlWrite::Request(written), _)) if written == id));
            } else {
                assert!(
                    completion.send(Err(HubError::Revoked)).is_err(),
                    "a never-started receipt must be discarded"
                );
                assert!(
                    link.pending.is_empty(),
                    "queued cancellation must not become a later Lagged notification"
                );
            }
        }
    }
}
