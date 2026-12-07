//! Connection-scoped NIP-42 proof jobs. The registry carries no secret keys.

use super::policy;
use crate::elapsed::{Deadline, Instant};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

/// A logical signer is selected only while its owner is still adopted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthRequest {
    /// The relay has already accepted this identity on this generation.
    Accepted,
    /// Another owner is producing the shared proof, or admission is deferred.
    Pending,
    /// This link has no shared proof job; the caller supplies fresh entropy.
    NeedsEntropy,
    /// Sign a fresh proof with this job-specific request tag.
    Proof([u8; 16]),
    /// This identity's current proof was explicitly refused.
    Refused,
}

struct Job {
    owner: u64,
    request: [u8; 16],
    challenge: String,
    until: Deadline,
    reassignments: u8,
    retry_after: Instant,
    event: Option<[u8; 32]>,
    refused: bool,
}
#[derive(Default)]
pub(crate) struct Authentication {
    challenge: Option<String>,
    accepted: BTreeSet<[u8; 32]>,
    jobs: BTreeMap<[u8; 32], Job>,
    starts: VecDeque<Instant>,
}
impl Authentication {
    pub fn retain_identities(&mut self, live: &BTreeSet<[u8; 32]>) {
        self.accepted.retain(|identity| live.contains(identity));
        self.jobs.retain(|identity, _| live.contains(identity));
    }
    pub fn challenge(&mut self, challenge: String) {
        if self.challenge.as_ref() == Some(&challenge) {
            return;
        }
        self.challenge = Some(challenge);
        // Challenges supersede unanswered jobs, never accepted identities.
        self.jobs.clear();
    }
    pub fn require(&mut self, identity: [u8; 32]) {
        self.accepted.remove(&identity);
        self.jobs.remove(&identity);
    }
    pub fn offer(
        &mut self,
        identity: [u8; 32],
        owner: u64,
        challenge: &str,
        live: &BTreeSet<u64>,
        request: [u8; 16],
        now: Instant,
    ) -> AuthRequest {
        if self.accepted.contains(&identity) {
            return AuthRequest::Accepted;
        }
        if self.challenge.as_deref() != Some(challenge) {
            return AuthRequest::Pending;
        }
        while self.starts.front().is_some_and(|at| {
            now.checked_duration_since(*at)
                .is_ok_and(|age| age >= Duration::from_secs(60))
        }) {
            self.starts.pop_front();
        }
        let mut reassignments = 0;
        let Ok(mut retry_after) = now.checked_add(Duration::from_secs(60)) else {
            return AuthRequest::Pending;
        };
        if let Some(job) = self.jobs.get(&identity) {
            if job.refused {
                return AuthRequest::Refused;
            }
            if job.until.remaining_at(now).is_ok() && live.contains(&job.owner) {
                return if job.owner == owner && job.event.is_none() {
                    AuthRequest::Proof(job.request)
                } else {
                    AuthRequest::Pending
                };
            }
            if now < job.retry_after {
                reassignments = job.reassignments.saturating_add(1);
                if reassignments > 1 {
                    return AuthRequest::Pending;
                }
                retry_after = job.retry_after;
            }
            // One immediate reassignment bounds a failed proof episode. Once
            // its rate window expires, allow a fresh episode: overlapping
            // same-identity scopes may keep this connection alive indefinitely.
            // Explicit refusals above remain terminal, and the shared start
            // budget below still bounds all identities together.
        }
        if self.jobs.len() >= policy::ENDPOINT_SCOPES && !self.jobs.contains_key(&identity) {
            return AuthRequest::Pending;
        }
        if self
            .jobs
            .iter()
            .filter(|(key, job)| {
                **key != identity && !job.refused && job.until.remaining_at(now).is_ok()
            })
            .count()
            >= 16
        {
            return AuthRequest::Pending;
        }
        if self.starts.len() >= 16
            || self.starts.back().is_some_and(|at| {
                now.checked_duration_since(*at)
                    .map_or(true, |age| age < Duration::from_millis(250))
            })
        {
            return AuthRequest::Pending;
        }
        self.starts.push_back(now);
        self.jobs.insert(
            identity,
            Job {
                owner,
                request,
                challenge: challenge.to_owned(),
                until: Deadline::from_start(now, Duration::from_secs(15))
                    .unwrap_or_else(|_| Deadline::expired()),
                reassignments,
                retry_after,
                event: None,
                refused: false,
            },
        );
        AuthRequest::Proof(request)
    }
    pub fn submit(
        &mut self,
        identity: [u8; 32],
        owner: u64,
        request: &str,
        challenge: &str,
        event: [u8; 32],
        now: Instant,
    ) -> bool {
        let Some(job) = self.jobs.get_mut(&identity) else {
            return false;
        };
        if job.owner != owner
            || job.until.remaining_at(now).is_err()
            || job.event.is_some()
            || job.refused
            || job.challenge != challenge
            || request != crate::socket::event::lower_hex(&job.request)
        {
            return false;
        }
        job.event = Some(event);
        true
    }
    pub fn verdict(&mut self, event: [u8; 32], accepted: bool) {
        let Some(identity) = self
            .jobs
            .iter()
            .find(|(_, job)| job.event == Some(event))
            .map(|(identity, _)| *identity)
        else {
            return;
        };
        if accepted {
            self.accepted.insert(identity);
            self.jobs.remove(&identity);
        } else if let Some(job) = self.jobs.get_mut(&identity) {
            job.refused = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owners_share_one_identity_job_but_not_another_identitys_permission() {
        let now = Instant::now().unwrap();
        let mut auth = Authentication::default();
        let live = BTreeSet::from([1, 2]);
        auth.challenge("a".into());
        assert_eq!(
            auth.offer([1; 32], 1, "a", &live, [1; 16], now),
            AuthRequest::Proof([1; 16])
        );
        assert_eq!(
            auth.offer([1; 32], 2, "a", &live, [2; 16], now),
            AuthRequest::Pending
        );
        assert!(auth.submit(
            [1; 32],
            1,
            &crate::socket::event::lower_hex(&[1; 16]),
            "a",
            [9; 32],
            now
        ));
        auth.verdict([9; 32], true);
        assert_eq!(
            auth.offer([1; 32], 2, "a", &live, [3; 16], now),
            AuthRequest::Accepted
        );
        assert_ne!(
            auth.offer([2; 32], 2, "a", &live, [3; 16], now),
            AuthRequest::Accepted
        );
        auth.challenge("b".into());
        assert_eq!(
            auth.offer([1; 32], 2, "b", &live, [4; 16], now),
            AuthRequest::Accepted
        );
        auth.require([1; 32]);
        assert_ne!(
            auth.offer([1; 32], 2, "b", &live, [5; 16], now),
            AuthRequest::Accepted
        );
    }
    #[test]
    fn revoked_job_is_reassigned_once_and_late_ack_cannot_open_new_job() {
        let now = Instant::now().unwrap();
        let mut auth = Authentication::default();
        auth.challenge("a".into());
        let live = BTreeSet::from([1, 2]);
        auth.offer([1; 32], 1, "a", &live, [1; 16], now);
        let later = now.checked_add(Duration::from_secs(1)).unwrap();
        assert_eq!(
            auth.offer([1; 32], 2, "a", &BTreeSet::from([2]), [2; 16], later),
            AuthRequest::Proof([2; 16])
        );
        auth.verdict([9; 32], true);
        assert_eq!(
            auth.offer([1; 32], 2, "a", &BTreeSet::from([2]), [3; 16], later),
            AuthRequest::Proof([2; 16])
        );
        assert_eq!(
            auth.offer(
                [1; 32],
                3,
                "a",
                &BTreeSet::from([3]),
                [3; 16],
                later.checked_add(Duration::from_secs(1)).unwrap()
            ),
            AuthRequest::Pending
        );
    }
    #[test]
    fn two_retired_proof_owners_cannot_starve_a_live_identity_after_the_rate_window() {
        let now = Instant::now().unwrap();
        let mut auth = Authentication::default();
        auth.challenge("stable".into());
        assert_eq!(
            auth.offer(
                [1; 32],
                1,
                "stable",
                &BTreeSet::from([1, 2, 3]),
                [1; 16],
                now
            ),
            AuthRequest::Proof([1; 16])
        );
        assert!(auth.submit(
            [1; 32],
            1,
            &crate::socket::event::lower_hex(&[1; 16]),
            "stable",
            [11; 32],
            now
        ));
        let reassigned = now.checked_add(Duration::from_secs(1)).unwrap();
        assert_eq!(
            auth.offer(
                [1; 32],
                2,
                "stable",
                &BTreeSet::from([2, 3]),
                [2; 16],
                reassigned
            ),
            AuthRequest::Proof([2; 16])
        );
        // Keep the immediate reassignment bound: a third owner does not create
        // an unbounded signing burst when two earlier owners were revoked.
        assert_eq!(
            auth.offer(
                [1; 32],
                3,
                "stable",
                &BTreeSet::from([3]),
                [3; 16],
                now.checked_add(Duration::from_secs(2)).unwrap()
            ),
            AuthRequest::Pending
        );
        let renewed = now.checked_add(Duration::from_secs(61)).unwrap();
        assert_eq!(
            auth.offer([1; 32], 3, "stable", &BTreeSet::from([3]), [4; 16], renewed),
            AuthRequest::Proof([4; 16]),
            "the proof budget renewed but a dead job permanently poisoned this identity"
        );
        // Delayed work from either exhausted owner, even with the same challenge,
        // cannot consume the new episode. Nor can its old positive/negative ACK.
        assert!(!auth.submit(
            [1; 32],
            1,
            &crate::socket::event::lower_hex(&[1; 16]),
            "stable",
            [12; 32],
            renewed
        ));
        assert!(!auth.submit(
            [1; 32],
            2,
            &crate::socket::event::lower_hex(&[2; 16]),
            "stable",
            [22; 32],
            renewed
        ));
        assert!(!auth.submit(
            [1; 32],
            3,
            &crate::socket::event::lower_hex(&[4; 16]),
            "older-challenge",
            [33; 32],
            renewed
        ));
        for accepted in [false, true] {
            auth.verdict([11; 32], accepted);
            assert_eq!(
                auth.offer([1; 32], 3, "stable", &BTreeSet::from([3]), [5; 16], renewed),
                AuthRequest::Proof([4; 16])
            );
        }
        assert!(auth.submit(
            [1; 32],
            3,
            &crate::socket::event::lower_hex(&[4; 16]),
            "stable",
            [44; 32],
            renewed
        ));
        auth.verdict([44; 32], true);
        assert_eq!(
            auth.offer([1; 32], 3, "stable", &BTreeSet::from([3]), [5; 16], renewed),
            AuthRequest::Accepted
        );
    }

    #[test]
    fn renewal_preserves_explicit_refusal_and_the_shared_start_budget() {
        let now = Instant::now().unwrap();
        let mut auth = Authentication::default();
        let live = BTreeSet::from([1]);
        auth.challenge("stable".into());
        for identity in 1..=16 {
            let at = now
                .checked_add(Duration::from_secs(u64::from(identity)))
                .unwrap();
            assert_eq!(
                auth.offer([identity; 32], 1, "stable", &live, [identity; 16], at),
                AuthRequest::Proof([identity; 16])
            );
            assert!(auth.submit(
                [identity; 32],
                1,
                &crate::socket::event::lower_hex(&[identity; 16]),
                "stable",
                [identity; 32],
                at
            ));
        }
        auth.verdict([16; 32], false);
        assert_eq!(
            auth.offer(
                [17; 32],
                1,
                "stable",
                &live,
                [17; 16],
                now.checked_add(Duration::from_secs(30)).unwrap()
            ),
            AuthRequest::Pending
        );
        assert_eq!(
            auth.offer(
                [16; 32],
                1,
                "stable",
                &live,
                [17; 16],
                now.checked_add(Duration::from_secs(80)).unwrap()
            ),
            AuthRequest::Refused
        );
        // Renewing a previously exhausted job still consumes shared capacity.
        assert_eq!(
            auth.offer(
                [1; 32],
                1,
                "stable",
                &live,
                [18; 16],
                now.checked_add(Duration::from_secs(80)).unwrap()
            ),
            AuthRequest::Proof([18; 16])
        );
        assert_eq!(
            auth.offer(
                [17; 32],
                1,
                "stable",
                &live,
                [19; 16],
                now.checked_add(Duration::from_secs(80)).unwrap()
            ),
            AuthRequest::Pending
        );
        assert_eq!(
            auth.offer(
                [17; 32],
                1,
                "stable",
                &live,
                [19; 16],
                now.checked_add(Duration::from_secs(81)).unwrap()
            ),
            AuthRequest::Proof([19; 16])
        );
    }
}
