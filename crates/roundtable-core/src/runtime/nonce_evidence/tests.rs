use super::*;
use crate::store::nonce_windows::{Claim, Index};
use std::collections::VecDeque;

struct Host {
    index: Index,
    id: WindowId,
    scope: Scope,
    marker: Option<u64>,
    reads: VecDeque<Result<Option<u64>, MarkerError>>,
    bindings: VecDeque<Result<Id, MarkerError>>,
    write_error: Option<MarkerError>,
    actions: Vec<Action>,
}
impl Host {
    fn new(known: u32, marker: Option<u64>) -> Self {
        let mut d = nonce_window::fixture();
        d.count = 4;
        d.installation = nonce_window::installation([1; 32], [2; 32]);
        let id = d.id();
        let scope = d.scope.clone();
        let mut index = Index::default();
        index.absorb(&Record::AllocationInitialized).unwrap();
        index.absorb(&Record::Opened(d)).unwrap();
        if known != 0 {
            index
                .absorb(&Record::Skipped {
                    window: id,
                    mask: known,
                })
                .unwrap();
        }
        Self {
            index,
            id,
            scope,
            marker,
            reads: VecDeque::new(),
            bindings: VecDeque::new(),
            write_error: None,
            actions: vec![],
        }
    }
    fn reconcile(&self, act: Option<Id>) -> Evidence {
        Evidence::reconcile([1; 32], self.id, self.scope.clone(), act).unwrap()
    }
    fn burn(&self, mask: u32) -> Evidence {
        Evidence::burn([1; 32], self.id, self.scope.clone(), mask, [0; 32], [0; 32]).unwrap()
    }
    fn run(&mut self, mut job: Evidence) -> Result<Outcome, Error> {
        for _ in 0..24 {
            let request = job.request().unwrap();
            let value = self.effect(request.action());
            if let Some(outcome) = job.apply(request.complete(value))? {
                return Ok(outcome);
            }
        }
        panic!("unbounded evidence sequence")
    }
    fn effect(&mut self, action: &Action) -> Value {
        self.actions.push(action.clone());
        match action {
            Action::ReadWindow(id) => Value::Window(self.index.windows.get(id).cloned()),
            Action::Installation(_) => {
                Value::Binding(self.bindings.pop_front().unwrap_or(Ok([2; 32])))
            }
            Action::ReadMarker(_) => {
                Value::Counter(self.reads.pop_front().unwrap_or(Ok(self.marker)))
            }
            Action::Park(_) => {
                if let Some(error) = self.write_error {
                    return Value::Marker(Err(error));
                }
                self.marker = Some(RETIRED);
                Value::Marker(Ok(()))
            }
            Action::Consume { previous, next, .. } => {
                assert_eq!(self.marker, Some(*previous));
                // Model an ambiguous write that happened before its error.
                self.marker = Some(*next);
                Value::Marker(self.write_error.map_or(Ok(()), Err))
            }
            Action::Preflight(w) => {
                self.index.clone().absorb(&w.record).unwrap();
                Value::Done
            }
            Action::Append(w) => {
                self.index.absorb(&w.record).unwrap();
                Value::Done
            }
        }
    }
    fn writes(&self) -> Vec<Write> {
        self.actions
            .iter()
            .filter_map(|a| {
                if let Action::Append(w) = a {
                    Some(w.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}

#[test]
fn all_four_bit_masks_reconcile_by_inclusion_and_preserve_act() {
    for known in 0..16 {
        for host in 0..16 {
            let mut h = Host::new(known, Some(host));
            let job = h.reconcile(Some([9; 32]));
            let result = h.run(job);
            let w = h.index.windows.get(&h.id).unwrap();
            if host as u32 & known == known {
                assert!(matches!(result, Ok(Outcome::Window(_))));
                assert_eq!(w.used(), host as u32);
                assert!(w.claims.is_empty());
                assert_eq!(h.writes().len(), usize::from(host as u32 != known));
                assert_eq!(
                    h.actions
                        .iter()
                        .filter(|a| matches!(a, Action::ReadWindow(_)))
                        .count(),
                    2
                );
                assert_eq!(
                    h.actions
                        .iter()
                        .filter(|a| matches!(a, Action::Installation(_)))
                        .count(),
                    2
                );
            } else {
                assert_eq!(result, Err(Error::Retired));
                assert_eq!(w.retired, Some(Retirement::MarkerBehind));
                assert_eq!(h.marker, Some(RETIRED));
            }
            assert!(h.writes().iter().all(|w| w.act == Some([9; 32])));
        }
    }
}
#[test]
fn precise_retirement_reasons_and_terminal_markers_are_not_rewritten() {
    for (marker, reason) in [
        (None, Retirement::MarkerMissing),
        (Some(RETIRED), Retirement::Local),
        (Some(16), Retirement::MarkerInvalid),
        (Some(RETIRED + 1), Retirement::MarkerInvalid),
    ] {
        let mut h = Host::new(0, marker);
        let job = h.reconcile(None);
        assert_eq!(h.run(job), Err(Error::Retired));
        assert_eq!(h.index.windows[&h.id].retired, Some(reason));
        if marker.is_none_or(|m| m >= RETIRED) {
            assert!(!h.actions.iter().any(|a| matches!(a, Action::Park(_))));
        }
    }
}
#[test]
fn failed_best_effort_parking_still_journals_retirement() {
    for fail_read in [false, true] {
        let mut h = Host::new(1, Some(2));
        h.write_error = Some(MarkerError::Unavailable);
        if fail_read {
            h.reads = VecDeque::from([Ok(Some(2)), Err(MarkerError::Unavailable)]);
        }
        let job = h.reconcile(None);
        assert_eq!(h.run(job), Err(Error::Retired));
        assert_eq!(
            h.index.windows[&h.id].retired,
            Some(Retirement::MarkerBehind)
        );
        assert_eq!(h.writes().len(), 1);
    }
}
#[test]
fn missing_marker_retires_but_access_errors_remain_errors() {
    for error in [MarkerError::Unavailable, MarkerError::Refused] {
        let mut h = Host::new(0, Some(0));
        h.reads.push_back(Err(error));
        let job = h.reconcile(None);
        assert_eq!(h.run(job), Err(Error::Marker(error)));
        assert!(h.writes().is_empty());
    }
}
#[test]
fn burn_durably_records_bits_despite_initial_or_final_binding_failure() {
    for final_check in [false, true] {
        for failure in [
            Err(MarkerError::Unavailable),
            Err(MarkerError::Refused),
            Ok([0; 32]),
            Ok([3; 32]),
        ] {
            let mut h = Host::new(0, Some(0));
            if final_check {
                h.bindings.push_back(Ok([2; 32]));
            }
            h.bindings.push_back(failure);
            let job = h.burn(3);
            assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Burned)));
            assert_eq!(h.index.windows[&h.id].used(), 3);
            assert!(h.index.windows[&h.id].claims.is_empty());
            assert!(!h
                .actions
                .iter()
                .any(|a| matches!(a, Action::Consume { .. })));
        }
    }
}
#[test]
fn burn_journals_despite_marker_read_or_ambiguous_consume_failure() {
    for read_failure in [true, false] {
        for error in [MarkerError::Unavailable, MarkerError::Refused] {
            let mut h = Host::new(0, Some(0));
            if read_failure {
                h.reads.push_back(Err(error));
            } else {
                h.write_error = Some(error);
            }
            let job = h.burn(5);
            assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Burned)));
            assert_eq!(h.index.windows[&h.id].used(), 5);
            assert_eq!(
                h.actions
                    .iter()
                    .filter(|a| matches!(a, Action::Consume { .. }))
                    .count(),
                usize::from(!read_failure)
            );
        }
    }
}
#[test]
fn burn_adopts_unknown_bits_then_consumes_only_remaining_evidence() {
    let mut h = Host::new(1, Some(3));
    let job = h.burn(6);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Burned)));
    assert_eq!(h.index.windows[&h.id].used(), 7);
    assert_eq!(h.writes().len(), 2);
    assert!(h.actions.iter().any(|a| matches!(
        a,
        Action::Consume {
            previous: 3,
            next: 7,
            ..
        }
    )));
    assert!(h.writes().iter().all(|w| w.act.is_none()));
}
#[test]
fn burn_missing_and_terminal_windows_or_already_used_bits_do_nothing() {
    let mut h = Host::new(3, Some(3));
    let job = h.burn(3);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Nothing)));
    h.index.windows.get_mut(&h.id).unwrap().retired = Some(Retirement::Local);
    let job = h.burn(0);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Nothing)));
    h.index.windows.clear();
    let job = h.burn(0);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Nothing)));
    assert!(h.actions.iter().all(|a| matches!(a, Action::ReadWindow(_))));
}
#[test]
fn burn_detects_conflict_before_already_used_check_and_journals_after_failed_park() {
    let mut h = Host::new(0, Some(1));
    h.index
        .absorb(&Record::Claimed {
            window: h.id,
            claim: Claim {
                mask: 1,
                owner: [8; 32],
                transcript: [9; 32],
            },
        })
        .unwrap();
    h.write_error = Some(MarkerError::Unavailable);
    let job = h.burn(1);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Conflict)));
    assert_eq!(h.index.windows[&h.id].retired, Some(Retirement::Local));
    assert!(!h
        .actions
        .iter()
        .any(|a| matches!(a, Action::Installation(_))));
}
#[test]
fn burn_retires_missing_marker_instead_of_recreating_it() {
    let mut h = Host::new(0, None);
    let job = h.burn(1);
    assert_eq!(h.run(job), Ok(Outcome::Burn(Burn::Burned)));
    assert_eq!(
        h.index.windows[&h.id].retired,
        Some(Retirement::MarkerMissing)
    );
    assert_eq!(h.marker, None);
}
#[test]
fn invalid_masks_scope_or_window_are_rejected_before_host_effects() {
    for mask in [0, 16, u32::MAX] {
        let mut h = Host::new(0, Some(0));
        let job = h.burn(mask);
        assert_eq!(h.run(job), Err(Error::Invalid));
        assert_eq!(h.actions.len(), 1);
    }
    let mut h = Host::new(0, Some(0));
    let mut job = h.reconcile(None);
    job.expected = nonce_window::fixture().scope;
    job.expected.wallet = [77; 32];
    assert_eq!(h.run(job), Err(Error::WrongScope));
    let mut h = Host::new(0, Some(0));
    let job = h.reconcile(None);
    h.index.windows.get_mut(&h.id).unwrap().skipped = 16;
    assert_eq!(h.run(job), Err(Error::Invalid));
}
#[test]
fn second_window_and_installation_checks_are_required_before_usable_result() {
    for mutate_binding in [true, false] {
        let mut h = Host::new(0, Some(0));
        let mut job = h.reconcile(None);
        loop {
            let request = job.request().unwrap();
            if matches!(request.action(), Action::ReadWindow(_)) && !h.actions.is_empty() {
                if mutate_binding {
                    h.bindings.push_back(Ok([3; 32]));
                } else {
                    h.index.windows.get_mut(&h.id).unwrap().retired = Some(Retirement::Local);
                }
            }
            let value = h.effect(request.action());
            match job.apply(request.complete(value)) {
                Ok(None) => {}
                Err(error) => {
                    assert_eq!(
                        error,
                        if mutate_binding {
                            Error::WrongScope
                        } else {
                            Error::Retired
                        }
                    );
                    break;
                }
                Ok(Some(_)) => panic!("changed window was admitted"),
            }
        }
    }
}
#[test]
fn foreign_same_bytes_reply_does_not_consume_original_request() {
    let mut h = Host::new(0, Some(0));
    let mut a = h.reconcile(None);
    let mut b = h.reconcile(None);
    let own = a.request().unwrap();
    let foreign = b.request().unwrap();
    assert_eq!(
        a.apply(foreign.complete(Value::Window(h.index.windows.get(&h.id).cloned()))),
        Err(Error::Reply)
    );
    let value = h.effect(own.action());
    assert_eq!(a.apply(own.complete(value)), Ok(None));
    assert!(a.request().is_ok());
}
#[test]
fn malformed_own_reply_is_terminal_and_requests_cannot_be_reissued() {
    let h = Host::new(0, Some(0));
    let mut job = h.reconcile(None);
    let request = job.request().unwrap();
    assert!(matches!(job.request(), Err(Error::State)));
    assert_eq!(job.apply(request.complete(Value::Done)), Err(Error::State));
    assert!(matches!(job.request(), Err(Error::State)));
}
