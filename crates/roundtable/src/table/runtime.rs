//! Internal runtime boundary for the concrete app-facing member.
//!
//! Only the effects that need the outside world live here. Tests can supply a
//! script, deterministic entropy and a clock without parameterizing Member or
//! allowing infrastructure into the formation and spending rules.

use crate::clock::{SystemTime, UNIX_EPOCH};
use crate::elapsed::Deadline as NativeDeadline;
use std::time::Duration;

#[cfg(test)]
use crate::addressing::TableStream;
use crate::socket::courier::{Courier, Progress};
use crate::socket::recovery_schedule::RecoverySchedule;
use crate::socket::seams::{
    Clock, Deadline, Entropy, LinkDiagnostic, LinkError, LinkFailure, LinkStep, RelayLink,
    StreamSigner,
};

pub(crate) struct RuntimeLink(
    Box<dyn RelayLink + Send>,
    #[cfg(any(test, feature = "test-support"))]
    Option<std::sync::Arc<std::sync::atomic::AtomicU64>>,
);

impl RuntimeLink {
    pub(crate) fn new(link: impl RelayLink + Send + 'static) -> Self {
        Self(
            Box::new(link),
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_requested(&self) {
        use std::sync::atomic::Ordering;
        if let Some(count) = &self.1 {
            // Saturation makes the observation unavailable, never a wrapped
            // zero. Count attempted requests too, including refused sends.
            let _ = count.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_add(1))
            });
        }
    }
}

impl RelayLink for RuntimeLink {
    fn evidence_class(&self) -> crate::socket::seams::evidence::EvidenceClass {
        self.0.evidence_class()
    }
    fn request_tracked(
        &mut self,
        message: &[u8],
        purpose: crate::socket::seams::RequestPurpose,
        deadline: Deadline,
        ticket: crate::socket::seams::evidence::SendTicket,
    ) -> Result<(), LinkError> {
        #[cfg(any(test, feature = "test-support"))]
        self.test_requested();
        self.0.request_tracked(message, purpose, deadline, ticket)
    }
    fn authentication_tracked(
        &mut self,
        message: &[u8],
        deadline: Deadline,
        ticket: crate::socket::seams::evidence::SendTicket,
    ) -> Result<(), LinkError> {
        self.0.authentication_tracked(message, deadline, ticket)
    }
    fn observation_authority(
        &self,
    ) -> Option<std::sync::Arc<dyn crate::socket::seams::ObservationAuthority>> {
        self.0.observation_authority()
    }
    fn observation_step(
        &mut self,
        poll: Deadline,
        message: Deadline,
    ) -> Result<LinkStep, LinkError> {
        self.0.observation_step(poll, message)
    }

    fn seal_ingress(&mut self) {
        self.0.seal_ingress();
    }
    fn ingress_drained(&self) -> bool {
        self.0.ingress_drained()
    }
    #[cfg(any(test, feature = "test-support"))]
    fn test_queued_eose(&self, id: crate::socket::grammar::SubscriptionId) -> Option<bool> {
        self.0.test_queued_eose(id)
    }
    fn capture_observation_prefix(&mut self) -> Option<u64> {
        self.0.capture_observation_prefix()
    }
    fn supports_observation_prefix(&self) -> bool {
        self.0.supports_observation_prefix()
    }
    fn observation_prefix_drained(&self, token: u64) -> bool {
        self.0.observation_prefix_drained(token)
    }
    fn release_observation_prefix(&mut self, token: u64) {
        self.0.release_observation_prefix(token);
    }

    fn request(
        &mut self,
        message: &[u8],
        purpose: crate::socket::seams::RequestPurpose,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        #[cfg(any(test, feature = "test-support"))]
        self.test_requested();
        self.0.request(message, purpose, deadline)
    }
    fn set_identity(&mut self, identity: [u8; 32]) -> Result<(), LinkError> {
        self.0.set_identity(identity)
    }
    fn authentication_request(
        &mut self,
        challenge: &str,
    ) -> Result<crate::socket::hub::AuthRequest, LinkError> {
        self.0.authentication_request(challenge)
    }
    fn authentication_required(&mut self) {
        self.0.authentication_required();
    }
    fn asynchronous(&self) -> bool {
        self.0.asynchronous()
    }
    fn control_pending(&self) -> bool {
        self.0.control_pending()
    }
    fn authentication_url(&self) -> Option<&str> {
        self.0.authentication_url()
    }
    fn offer_write_permit(
        &self,
        event_id: [u8; 32],
        grant_id: [u8; 32],
        carrier: crate::socket::hub::Authority,
        class: crate::socket::hub::WriteClass,
        expires: NativeDeadline,
    ) -> Option<crate::socket::hub::WritePermit> {
        self.0
            .offer_write_permit(event_id, grant_id, carrier, class, expires)
    }
    fn publish_authorized(
        &mut self,
        event: &[u8],
        permit: crate::socket::hub::WritePermit,
        deadline: Deadline,
    ) -> Result<(), LinkError> {
        self.0.publish_authorized(event, permit, deadline)
    }
    fn connection_id(&self) -> Option<u64> {
        self.0.connection_id()
    }

    fn diagnostic(&self) -> Option<LinkDiagnostic> {
        self.0.diagnostic()
    }

    fn send(&mut self, message: &[u8], deadline: Deadline) -> Result<(), LinkError> {
        #[cfg(any(test, feature = "test-support"))]
        if serde_json::from_slice::<serde_json::Value>(message)
            .ok()
            .is_some_and(|v| v.get(0).and_then(serde_json::Value::as_str) == Some("REQ"))
        {
            self.test_requested();
        }
        self.0.send(message, deadline)
    }

    fn step(&mut self, deadline: Deadline) -> Result<LinkStep, LinkError> {
        self.0.step(deadline)
    }
}

struct RuntimeClock(Box<dyn Clock + Send>);
impl Clock for RuntimeClock {
    fn now_unix(&self) -> u64 {
        self.0.now_unix()
    }
}

struct RuntimeEntropy(Box<dyn Entropy + Send>);
impl Entropy for RuntimeEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.0.fill(bytes)
    }
}

struct SystemClock;
impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
}

type Connector = dyn FnMut(&str, Deadline) -> Result<RuntimeLink, LinkFailure> + Send;

pub(crate) struct Runtime {
    clock: RuntimeClock,
    entropy: RuntimeEntropy,
    connector: Box<Connector>,
    authority: Option<std::sync::Arc<std::sync::Mutex<crate::socket::hub::Authority>>>,
    #[cfg(any(test, feature = "test-support"))]
    test_requests: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Entropy for Runtime {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        self.entropy.fill(bytes)
    }
}

impl Runtime {
    pub(crate) fn production() -> Self {
        let authority = std::sync::Arc::new(std::sync::Mutex::new(
            crate::socket::hub::Authority::default(),
        ));
        let for_connector = authority.clone();
        let runtime = Self {
            clock: RuntimeClock(Box::new(SystemClock)),
            entropy: RuntimeEntropy(Box::new(super::member::OsEntropy)),
            authority: Some(authority),
            #[cfg(any(test, feature = "test-support"))]
            test_requests: Default::default(),
            connector: Box::new(move |url, _deadline| {
                let authority = for_connector
                    .lock()
                    .map(|authority| authority.clone())
                    .unwrap_or_default();
                crate::socket::hub::link::SharedLink::attach(url, authority)
                    .map(RuntimeLink::new)
                    .map_err(|error| LinkFailure {
                        error: match error {
                            crate::socket::hub::HubError::Deferred
                            | crate::socket::hub::HubError::Capacity => LinkError::Deferred,
                            crate::socket::hub::HubError::Revoked => LinkError::Canceled,
                            _ => LinkError::Broken,
                        },
                        diagnostic: LinkDiagnostic {
                            phase: crate::socket::seams::LinkPhase::Configuration,
                            kind: if matches!(
                                error,
                                crate::socket::hub::HubError::Deferred
                                    | crate::socket::hub::HubError::Capacity
                                    | crate::socket::hub::HubError::Revoked
                            ) {
                                crate::socket::seams::LinkFailureKind::Unavailable
                            } else {
                                crate::socket::seams::LinkFailureKind::Failed
                            },
                        },
                    })
            }),
        };
        #[cfg(any(test, feature = "test-support"))]
        let runtime = runtime.observe_test_requests();
        runtime
    }

    #[cfg(any(test, feature = "test-support"))]
    fn observe_test_requests(mut self) -> Self {
        let requests = self.test_requests.clone();
        let mut connector = self.connector;
        self.connector = Box::new(move |url, deadline| {
            let mut link = connector(url, deadline)?;
            link.1 = Some(requests.clone());
            Ok(link)
        });
        self
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn test_request_count(&self) -> Option<u64> {
        let count = self.test_requests.load(std::sync::atomic::Ordering::SeqCst);
        (count != u64::MAX).then_some(count)
    }

    pub(crate) fn set_authority(&mut self, authority: crate::socket::hub::Authority) -> bool {
        if let Some(slot) = &self.authority {
            if let Ok(mut old) = slot.lock() {
                if old.same_generation(&authority) {
                    return false;
                }
                old.revoke();
                *old = authority;
                return true;
            }
        }
        false
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new(
        clock: impl Clock + Send + 'static,
        entropy: impl Entropy + Send + 'static,
        mut connector: impl FnMut(&str, Deadline) -> Result<RuntimeLink, LinkError> + Send + 'static,
    ) -> Self {
        let runtime = Self {
            clock: RuntimeClock(Box::new(clock)),
            authority: Some(std::sync::Arc::new(std::sync::Mutex::new(
                crate::socket::hub::Authority::default(),
            ))),
            entropy: RuntimeEntropy(Box::new(entropy)),
            #[cfg(any(test, feature = "test-support"))]
            test_requests: Default::default(),
            connector: Box::new(move |url, deadline| {
                connector(url, deadline).map_err(LinkFailure::from)
            }),
        };
        #[cfg(any(test, feature = "test-support"))]
        let runtime = runtime.observe_test_requests();
        runtime
    }

    pub(crate) fn tally_connect(&mut self, url: &str) -> Result<RuntimeLink, LinkError> {
        (self.connector)(url, Deadline::after(Duration::from_millis(1))).map_err(|e| e.error)
    }
    pub(crate) fn tally_authority(&self) -> Option<crate::socket::hub::Authority> {
        self.authority
            .as_ref()?
            .lock()
            .ok()
            .map(|a| a.clone())
            .filter(|a| a.is_current())
    }
    pub(crate) fn now_unix(&self) -> u64 {
        self.clock.now_unix()
    }

    pub(crate) fn pump<A: crate::Addressing>(
        &mut self,
        courier: &mut Courier<A, RuntimeLink>,
        signer: &(impl StreamSigner + ?Sized),
        budget: usize,
        max_duration: Duration,
    ) -> Progress {
        self.pump_until(courier, signer, budget, Deadline::after(max_duration))
    }

    pub(crate) fn pump_until<A: crate::Addressing>(
        &mut self,
        courier: &mut Courier<A, RuntimeLink>,
        signer: &(impl StreamSigner + ?Sized),
        budget: usize,
        deadline: Deadline,
    ) -> Progress {
        courier.pump_diagnosed(
            signer,
            &self.clock,
            &mut self.entropy,
            &mut self.connector,
            budget,
            deadline,
        )
    }

    /// Service existing connections only. A connection lost during the poll
    /// cannot invoke the host connector; the courier retains its read credits.
    pub(crate) fn pump_connected_until<A: crate::Addressing>(
        &mut self,
        courier: &mut Courier<A, RuntimeLink>,
        signer: &(impl StreamSigner + ?Sized),
        budget: usize,
        deadline: Deadline,
    ) -> Progress {
        courier.pump_diagnosed(
            signer,
            &self.clock,
            &mut self.entropy,
            |_, _| Err(LinkError::Canceled.into()),
            budget,
            deadline,
        )
    }

    pub(crate) fn pump_with_recovery_until<A: crate::Addressing>(
        &mut self,
        courier: &mut Courier<A, RuntimeLink>,
        signer: &(impl StreamSigner + ?Sized),
        budget: usize,
        deadline: Deadline,
        recovery: &mut RecoverySchedule,
    ) -> Progress {
        courier.pump_diagnosed_with_recovery_budget(
            signer,
            &self.clock,
            &mut self.entropy,
            &mut self.connector,
            budget,
            deadline,
            Some(recovery),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socket::event::Window;
    use crate::table::member::SealKey;
    use std::sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    };

    struct ClockAt(Arc<AtomicU64>);
    impl Clock for ClockAt {
        fn now_unix(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    struct CountingEntropy(Arc<AtomicUsize>);
    impl Entropy for CountingEntropy {
        fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
            let seed = self.0.fetch_add(1, Ordering::SeqCst) + 1;
            bytes.fill(seed as u8);
            Some(())
        }
    }

    struct NoIoAfterDeadline;
    impl RelayLink for NoIoAfterDeadline {
        fn send(&mut self, _: &[u8], _: Deadline) -> Result<(), LinkError> {
            panic!("dial exhausted the turn; no write budget remains");
        }
        fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
            panic!("dial exhausted the turn; no read budget remains");
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[test]
    fn request_observation_is_runtime_scoped_and_counts_refused_reads_once() {
        use crate::socket::seams::{evidence, RequestPurpose};
        use bitcoin::hashes::{sha256, Hash};
        struct RejectWrites;
        impl RelayLink for RejectWrites {
            fn send(&mut self, _: &[u8], _: Deadline) -> Result<(), LinkError> {
                Err(LinkError::Refused)
            }
            fn step(&mut self, _: Deadline) -> Result<LinkStep, LinkError> {
                Ok(LinkStep::Quiet)
            }
        }
        let make = || {
            Runtime::new(
                ClockAt(Arc::new(AtomicU64::new(1_800_000_000))),
                CountingEntropy(Arc::new(AtomicUsize::new(0))),
                |_, _| Ok(RuntimeLink::new(RejectWrites)),
            )
        };
        let (mut first, second) = (make(), make());
        let end = Deadline::after(Duration::from_secs(1));
        let mut link = (first.connector)("ws://fixture/", end).unwrap();
        let request = br#"["REQ","rtf-00000000000000000000000000000000",{}]"#;
        assert_eq!(link.send(br#"["EVENT",{}]"#, end), Err(LinkError::Refused));
        assert_eq!(first.test_request_count(), Some(0));
        assert_eq!(link.send(request, end), Err(LinkError::Refused));
        assert_eq!(first.test_request_count(), Some(1));
        assert_eq!(
            link.request(request, RequestPurpose::Finite, end),
            Err(LinkError::Refused)
        );
        assert_eq!(first.test_request_count(), Some(2));
        let (send, ticket) = evidence::SendEvidence::new(
            evidence::RequestKey::new(
                evidence::ConnectionToken::new(),
                evidence::OwnerToken::new(),
                evidence::RequestId::Subscription(*b"rtf-00000000000000000000000000000000"),
                sha256::Hash::hash(request).to_byte_array(),
                evidence::Purpose::Finite,
            ),
            evidence::EvidenceClass::LocalFlushed,
        );
        assert_eq!(
            link.request_tracked(request, RequestPurpose::Finite, end, ticket),
            Err(LinkError::Refused)
        );
        assert_eq!(first.test_request_count(), Some(3));
        assert_eq!(send.send_state(), evidence::SendState::MayHaveSent);
        drop(send);
        // Replacing a connection cannot reset the wallet runtime's observation.
        drop(link);
        let mut next = (first.connector)("ws://fixture/", end).unwrap();
        assert_eq!(
            next.request(request, RequestPurpose::Finite, end),
            Err(LinkError::Refused)
        );
        assert_eq!(first.test_request_count(), Some(4));
        assert_eq!(second.test_request_count(), Some(0));
        // A saturated counter cannot certify that private work made zero reads.
        first.test_requests.store(u64::MAX - 1, Ordering::SeqCst);
        assert_eq!(
            next.request(request, RequestPurpose::Finite, end),
            Err(LinkError::Refused)
        );
        assert_eq!(first.test_request_count(), None);
        assert_eq!(
            next.request(request, RequestPurpose::Finite, end),
            Err(LinkError::Refused)
        );
        assert_eq!(first.test_request_count(), None);
    }

    #[test]
    fn the_injected_runtime_owns_clock_entropy_and_the_total_dial_budget() {
        let now = Arc::new(AtomicU64::new(1_800_000_000));
        let fills = Arc::new(AtomicUsize::new(0));
        let dials = Arc::new(AtomicUsize::new(0));
        let dial_count = Arc::clone(&dials);
        let mut runtime = Runtime::new(
            ClockAt(Arc::clone(&now)),
            CountingEntropy(Arc::clone(&fills)),
            move |_, deadline| {
                dial_count.fetch_add(1, Ordering::SeqCst);
                // Simulate a connector returning at its deadline, including the
                // case where a successful handshake used the final budget slice.
                while let Some(remaining) = deadline.remaining() {
                    std::thread::sleep(remaining);
                }
                Ok(RuntimeLink::new(NoIoAfterDeadline))
            },
        );
        let mut bytes = [0; 32];
        runtime.fill(&mut bytes).unwrap();
        let signer =
            SealKey::from_secret(bitcoin::secp256k1::SecretKey::from_slice(&bytes).unwrap());
        assert!(fills.load(Ordering::SeqCst) > 0);
        now.store(1_800_000_100, Ordering::SeqCst);
        assert_eq!(runtime.now_unix(), 1_800_000_100);
        let mut courier = Courier::new(
            TableStream::new(signer.public()),
            vec!["ws://127.0.0.1:9111/".to_owned()],
            0,
            Window {
                table_created: 1_800_000_000,
                backdate_margin: 7200,
                now: runtime.now_unix(),
            },
        )
        .unwrap();
        let progress = runtime.pump(&mut courier, &signer, 32, Duration::from_millis(10));
        assert_eq!(dials.load(Ordering::SeqCst), 1);
        assert!(progress.budget_exhausted);
        assert_eq!(progress.work.next_wakeup_unix, Some(runtime.now_unix()));
    }
}
