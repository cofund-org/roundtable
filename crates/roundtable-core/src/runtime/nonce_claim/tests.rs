use super::*;
use crate::store::nonce_windows::Index;
struct Host {
    index: Index,
    id: WindowId,
    scope: Scope,
    marker: u64,
    consume_error: Option<MarkerError>,
    actions: Vec<Action>,
}
impl Host {
    fn new(marker: u64) -> Self {
        let mut d = nonce_window::fixture();
        d.count = 4;
        d.installation = nonce_window::installation([1; 32], [2; 32]);
        let scope = d.scope.clone();
        let id = d.id();
        let mut index = Index::default();
        index.absorb(&Record::AllocationInitialized).unwrap();
        index.absorb(&Record::Opened(d)).unwrap();
        Self {
            index,
            id,
            scope,
            marker,
            consume_error: None,
            actions: vec![],
        }
    }
    fn job(&self) -> Claim {
        Claim::new(
            [1; 32],
            self.id,
            self.scope.clone(),
            Binding {
                mask: 1,
                owner: [6; 32],
                transcript: [7; 32],
            },
            Some([8; 32]),
        )
        .unwrap()
    }
    fn effect(&mut self, action: &Action) -> Value {
        self.actions.push(action.clone());
        match action {
            Action::ReadWindow(id) => Value::Window(self.index.windows.get(id).cloned()),
            Action::Installation(_) => Value::Binding(Ok([2; 32])),
            Action::ReadMarker(_) => Value::Counter(Ok(Some(self.marker))),
            Action::Park(_) => {
                self.marker = super::super::nonce_retirement::RETIRED;
                Value::Marker(Ok(()))
            }
            Action::Preflight(w) => {
                assert_eq!(w.act, Some([8; 32]));
                self.index.clone().absorb(&w.record).unwrap();
                Value::Done
            }
            Action::Append(w) => {
                assert_eq!(w.act, Some([8; 32]));
                self.index.absorb(&w.record).unwrap();
                Value::Done
            }
            Action::Consume { previous, next, .. } => {
                assert_eq!(self.marker, *previous);
                self.marker = *next;
                Value::Marker(self.consume_error.map_or(Ok(()), Err))
            }
        }
    }
    fn run(&mut self, job: &mut Claim) -> Result<(), Error> {
        for _ in 0..30 {
            let request = job.request()?;
            let value = self.effect(request.action());
            if job.apply(request.complete(value))? {
                return Ok(());
            }
        }
        panic!("claim did not terminate")
    }
}
#[test]
fn nonce_claim_requires_successful_consume_then_exact_context_append() {
    let mut h = Host::new(0);
    let mut job = h.job();
    assert_eq!(h.run(&mut job), Ok(()));
    let c = h
        .actions
        .iter()
        .position(|a| matches!(a, Action::Consume { .. }))
        .unwrap();
    let p = h
        .actions
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::Preflight(Write {
                    record: Record::Claimed { .. },
                    ..
                })
            )
        })
        .unwrap();
    let a = h
        .actions
        .iter()
        .position(|a| {
            matches!(
                a,
                Action::Append(Write {
                    record: Record::Claimed { .. },
                    ..
                })
            )
        })
        .unwrap();
    assert!(p < c && c < a);
    assert_eq!(a, h.actions.len() - 1);
    assert_eq!(h.index.windows[&h.id].claims.len(), 1);
    assert!(matches!(job.request(), Err(Error::State)));
}
#[test]
fn nonce_claim_unknown_bits_remain_skipped_and_never_become_claims() {
    for marker in [1, 2, 3] {
        let mut h = Host::new(marker);
        let mut job = h.job();
        let result = h.run(&mut job);
        assert_eq!(
            result,
            if marker & 1 == 0 {
                Ok(())
            } else {
                Err(Error::Used)
            }
        );
        assert_eq!(h.index.windows[&h.id].skipped, marker as u32);
        assert_eq!(
            h.index.windows[&h.id].claims.len(),
            usize::from(marker & 1 == 0)
        );
    }
}
#[test]
fn nonce_claim_ambiguous_or_refused_consume_never_produces_a_claim() {
    for error in [MarkerError::Unavailable, MarkerError::Refused] {
        let mut h = Host::new(0);
        h.consume_error = Some(error);
        let mut job = h.job();
        assert_eq!(
            h.run(&mut job),
            Err(Error::Window(evidence::Error::Marker(error)))
        );
        assert_eq!(h.marker, 1);
        assert!(h.index.windows[&h.id].claims.is_empty());
        assert!(matches!(job.request(), Err(Error::State)));
        let mut fresh = h.job();
        assert_eq!(h.run(&mut fresh), Err(Error::Used));
        assert_eq!(h.index.windows[&h.id].skipped, 1);
        assert!(h.index.windows[&h.id].claims.is_empty());
    }
}
#[test]
fn nonce_claim_stop_at_every_boundary_finishes_only_already_owed_claims() {
    for cut in 0..14 {
        let mut h = Host::new(0);
        let mut job = h.job();
        let mut completed = false;
        for _ in 0..cut {
            let req = job.request().unwrap();
            let value = h.effect(req.action());
            if job.apply(req.complete(value)).unwrap() {
                completed = true;
                break;
            }
        }
        if completed {
            continue;
        }
        let consumed = h
            .actions
            .iter()
            .any(|a| matches!(a, Action::Consume { .. }));
        job.stop();
        let result = h.run(&mut job);
        assert_eq!(result, if consumed { Ok(()) } else { Err(Error::Closed) });
        assert_eq!(h.index.windows[&h.id].claims.len(), usize::from(consumed));
        assert_eq!(
            h.actions
                .iter()
                .filter(|a| matches!(a, Action::Consume { .. }))
                .count(),
            usize::from(consumed)
        );
    }
}
#[test]
fn nonce_claim_stop_during_consume_still_requires_its_append() {
    let mut h = Host::new(0);
    let mut job = h.job();
    loop {
        let req = job.request().unwrap();
        let consuming = matches!(req.action(), Action::Consume { .. });
        let value = h.effect(req.action());
        if consuming {
            job.stop();
        }
        assert!(!job.apply(req.complete(value)).unwrap());
        if consuming {
            break;
        }
    }
    assert!(h.index.windows[&h.id].claims.is_empty());
    assert_eq!(h.run(&mut job), Ok(()));
    assert_eq!(h.index.windows[&h.id].claims.len(), 1);
}
#[test]
fn nonce_claim_stop_during_reconciliation_still_records_negative_evidence() {
    let mut h = Host::new(2);
    let mut job = h.job();
    loop {
        let req = job.request().unwrap();
        let observed = matches!(req.action(), Action::ReadMarker(_));
        let value = h.effect(req.action());
        assert!(!job.apply(req.complete(value)).unwrap());
        if observed {
            break;
        }
    }
    job.stop();
    assert_eq!(h.run(&mut job), Err(Error::Closed));
    assert_eq!(h.index.windows[&h.id].skipped, 2);
    assert!(h.index.windows[&h.id].claims.is_empty());
    assert!(!h
        .actions
        .iter()
        .any(|a| matches!(a, Action::Consume { .. })));
}
#[test]
fn nonce_claim_foreign_same_bytes_reply_does_not_consume_original() {
    let mut h = Host::new(0);
    let mut a = h.job();
    let mut b = h.job();
    let own = a.request().unwrap();
    let other = b.request().unwrap();
    let value = h.effect(other.action());
    assert_eq!(a.apply(other.complete(value)), Err(Error::Reply));
    let value = h.effect(own.action());
    assert_eq!(a.apply(own.complete(value)), Ok(false));
    assert_eq!(h.run(&mut a), Ok(()));
}
#[test]
fn nonce_claim_invalid_binding_refuses_before_reconciliation_or_consume() {
    for invalid in 0..3 {
        let mut h = Host::new(0);
        let mut job = h.job();
        match invalid {
            0 => job.binding.mask = 16,
            1 => job.binding.owner = [0; 32],
            _ => job.binding.transcript = [0; 32],
        };
        assert_eq!(
            h.run(&mut job),
            Err(Error::Window(evidence::Error::Invalid))
        );
        assert!(h
            .actions
            .iter()
            .all(|a| matches!(a, Action::ReadWindow(_) | Action::Installation(_))));
    }
}
