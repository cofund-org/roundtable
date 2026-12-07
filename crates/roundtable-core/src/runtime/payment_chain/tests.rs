use super::*;
use crate::runtime::time::{ClockSource, UnixTime};
use bitcoin::{absolute, hashes::Hash, transaction, Amount, TxIn};
use crate::transport::memory::MemoryBudget;

struct Fixture {
    clock: ClockSource,
    gate: AdmissionGate,
    budget: &'static MemoryBudget,
    tip: Tip,
    parents: Vec<Arc<Transaction>>,
    transactions: BTreeMap<Txid, Arc<Transaction>>,
    histories: BTreeMap<ScriptBuf, Vec<History>>,
    coins: Vec<Coin>,
}
fn transaction(previous: OutPoint, script: u8) -> Arc<Transaction> {
    Arc::new(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: previous,
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes(vec![script]),
        }],
    })
}
impl Fixture {
    fn new() -> Self {
        let parent = transaction(OutPoint::new(Txid::from_byte_array([1; 32]), 0), 0x51);
        let id = parent.compute_txid();
        Self {
            clock: ClockSource::new([1; 16]).unwrap(),
            gate: AdmissionGate::new(),
            budget: Box::leak(Box::new(MemoryBudget::new(64 * 1024 * 1024))),
            tip: Tip {
                height: 500,
                hash: BlockHash::from_byte_array([5; 32]),
            },
            parents: vec![parent.clone()],
            transactions: [(id, parent)].into(),
            histories: BTreeMap::new(),
            coins: vec![Coin {
                outpoint: OutPoint::new(id, 0),
                value: 10_000,
                height: 400,
            }],
        }
    }
    fn now(&mut self, ms: u64) -> Moment {
        self.clock
            .sample(UnixTime::from_seconds(0), Duration::from_millis(ms))
            .unwrap()
            .monotonic
    }
    fn start(&mut self, purpose: Purpose) -> Acquisition {
        let inputs = self
            .parents
            .iter()
            .map(|p| Input {
                outpoint: OutPoint::new(p.compute_txid(), 0),
                output: Some(p.output[0].clone()),
            })
            .collect();
        let until = Deadline::after(self.now(0), Duration::from_secs(6)).unwrap();
        Acquisition::new(
            Txid::from_byte_array([9; 32]),
            inputs,
            purpose,
            until,
            MAX_REQUESTS,
            self.gate.clone(),
            MemoryGuard::new_in(self.budget),
        )
        .unwrap()
    }
    fn reply(&self, query: &Query) -> Result<Reply, Error> {
        Ok(match query {
            Query::Tip => Reply::Tip(self.tip),
            Query::History(script) => {
                Reply::History(self.histories.get(script).cloned().unwrap_or_default())
            }
            Query::Transaction(id) => Reply::Transaction(
                self.transactions
                    .get(id)
                    .cloned()
                    .ok_or(Error::Unavailable)?,
            ),
            Query::Header(height) => Reply::Header(BlockHash::from_byte_array([*height as u8; 32])),
            Query::Unspent(_) => Reply::Unspent(self.coins.clone()),
        })
    }
    fn run(&mut self, a: &mut Acquisition) -> Result<Output, Error> {
        for _ in 0..100_000 {
            match a.advance(self.now(0))? {
                Progress::Read(request) => {
                    let reply = self.reply(request.query());
                    a.accept(request, reply, self.now(0))?;
                }
                Progress::Yield => (),
                Progress::Complete(output) => return Ok(output),
            }
        }
        panic!("unbounded acquisition")
    }
    fn spend(&mut self, index: usize, height: i64, script: u8) -> Txid {
        let parent = &self.parents[index];
        let tx = transaction(OutPoint::new(parent.compute_txid(), 0), script);
        let id = tx.compute_txid();
        self.histories
            .entry(parent.output[0].script_pubkey.clone())
            .or_default()
            .push(History { txid: id, height });
        self.transactions.insert(id, tx);
        id
    }
}

#[test]
fn approval_requires_parent_output_and_exact_unspent_value() {
    for alteration in 0..4 {
        let mut f = Fixture::new();
        let mut a = f.start(Purpose::Approval);
        match alteration {
            1 => f.coins[0].value += 1,
            2 => f.coins.clear(),
            3 => {
                f.transactions.insert(
                    f.parents[0].compute_txid(),
                    transaction(OutPoint::null(), 0x52),
                );
            }
            _ => (),
        }
        let result = f.run(&mut a).unwrap();
        assert_eq!(result.actionable, alteration == 0);
        assert!(!result.submittable);
        assert_eq!(result.facts.len(), 1);
        assert_eq!(result.observation.unwrap().tip_height, 500);
    }
}

#[test]
fn partial_unknown_does_not_erase_an_independent_confirmed_conflict() {
    let mut f = Fixture::new();
    let second = transaction(OutPoint::new(Txid::from_byte_array([2; 32]), 0), 0x52);
    f.parents.push(second);
    let spender = f.spend(0, 499, 0x53);
    f.histories.insert(
        f.parents[1].output[0].script_pubkey.clone(),
        vec![History {
            txid: Txid::from_byte_array([3; 32]),
            height: 0,
        }],
    );
    let mut a = f.start(Purpose::Observe);
    let result = f.run(&mut a).unwrap();
    assert_eq!(result.facts[1].state, InputChainState::Unknown);
    assert_eq!(result.observation.unwrap().spender, Some(spender));
    assert_eq!(result.observation.unwrap().spender_confirmations, Some(2));
    assert!(matches!(
        result.facts[0].state,
        InputChainState::Spent { block: Some(_), .. }
    ));
}

#[test]
fn contradictory_spenders_and_heights_make_only_that_input_unknown() {
    for same in [false, true] {
        let mut f = Fixture::new();
        f.spend(0, 0, 0x53);
        f.spend(0, 499, if same { 0x53 } else { 0x54 });
        let mut a = f.start(Purpose::Observe);
        assert_eq!(
            f.run(&mut a).unwrap().facts[0].state,
            InputChainState::Unknown
        );
    }
}

#[test]
fn history_txid_mismatch_oversize_or_future_height_cannot_invent_unspent_evidence() {
    for mode in 0..3 {
        let mut f = Fixture::new();
        let spender = f.spend(0, if mode == 2 { 501 } else { 0 }, 0x53);
        if mode == 0 {
            f.transactions.insert(spender, f.parents[0].clone());
        }
        if mode == 1 {
            f.histories.values_mut().next().unwrap().resize(
                MAX_HISTORY + 1,
                History {
                    txid: spender,
                    height: 0,
                },
            );
        }
        let mut a = f.start(Purpose::Observe);
        assert_eq!(
            f.run(&mut a).unwrap().facts[0].state,
            InputChainState::Unknown
        );
    }
}

#[test]
fn signed_submission_is_separate_from_signing_and_checks_fact_coverage() {
    for bad in 0..5 {
        let mut f = Fixture::new();
        let spender = f.spend(0, 0, 0x53);
        let mut observed = f.start(Purpose::Observe);
        let mut facts = f.run(&mut observed).unwrap().facts;
        match bad {
            1 => facts.clear(),
            2 => facts.push(facts[0].clone()),
            3 => {
                facts[0].state = InputChainState::Spent {
                    txid: spender,
                    confirmations: 1,
                    block: Some(f.tip.hash),
                }
            }
            4 => {
                facts[0].state = InputChainState::Spent {
                    txid: Txid::from_byte_array([9; 32]),
                    confirmations: 0,
                    block: None,
                }
            }
            _ => (),
        }
        f.coins.clear();
        let mut a = f.start(Purpose::Submission(facts));
        let output = f.run(&mut a).unwrap();
        assert!(!output.actionable);
        assert_eq!(output.submittable, bad == 0);
    }
}

#[test]
fn coinbase_maturity_is_checked_for_signing_and_submission() {
    for height in [0, 400, 401, 402, 501] {
        for submission in [false, true] {
            let mut f = Fixture::new();
            let coinbase = transaction(OutPoint::null(), 0x51);
            let id = coinbase.compute_txid();
            f.parents = vec![coinbase.clone()];
            f.transactions = [(id, coinbase)].into();
            f.coins[0] = Coin {
                outpoint: OutPoint::new(id, 0),
                value: 10_000,
                height,
            };
            f.histories.insert(
                ScriptBuf::from_bytes(vec![0x51]),
                vec![History {
                    txid: id,
                    height: height.into(),
                }],
            );
            let purpose = if submission {
                Purpose::Submission(vec![InputChainObservation {
                    outpoint: OutPoint::new(id, 0),
                    state: InputChainState::Unspent,
                }])
            } else {
                Purpose::Actionable
            };
            let mut a = f.start(purpose);
            let output = f.run(&mut a).unwrap();
            assert_eq!(
                output.actionable || output.submittable,
                matches!(height, 400 | 401)
            );
        }
    }
}

#[test]
fn changed_tip_hash_or_height_refuses_even_when_inputs_are_valid() {
    for hash in [false, true] {
        let mut f = Fixture::new();
        let mut a = f.start(Purpose::Approval);
        let mut tips = 0;
        loop {
            match a.advance(f.now(0)) {
                Ok(Progress::Read(request)) => {
                    if matches!(request.query(), Query::Tip) {
                        tips += 1;
                        if tips == 3 {
                            if hash {
                                f.tip.hash = BlockHash::from_byte_array([6; 32]);
                            } else {
                                f.tip.height += 1;
                            }
                        }
                    }
                    let reply = f.reply(request.query());
                    if let Err(error) = a.accept(request, reply, f.now(0)) {
                        assert_eq!(error, Error::Changed);
                        break;
                    }
                }
                Ok(Progress::Yield) => (),
                _ => panic!("changed tip accepted"),
            }
        }
    }
}

#[test]
fn pending_read_never_reissues_and_cross_acquisition_reply_is_terminal() {
    let mut f = Fixture::new();
    let mut a = f.start(Purpose::Approval);
    let mut b = f.start(Purpose::Approval);
    let Progress::Read(request) = a.advance(f.now(0)).unwrap() else {
        panic!()
    };
    assert!(matches!(a.advance(f.now(0)), Ok(Progress::Yield)));
    assert!(matches!(b.advance(f.now(0)), Ok(Progress::Read(_))));
    assert_eq!(
        b.accept(request, Ok(Reply::Tip(f.tip)), f.now(0)),
        Err(Error::Binding)
    );
    assert!(matches!(b.advance(f.now(0)), Err(Error::Stale)));
}

#[test]
fn expired_or_revoked_or_new_clock_reply_cannot_resume_acquisition() {
    for mode in 0..3 {
        let mut f = Fixture::new();
        let mut a = f.start(Purpose::Approval);
        let Progress::Read(request) = a.advance(f.now(0)).unwrap() else {
            panic!()
        };
        if mode == 1 {
            f.gate.revoke();
        }
        if mode == 2 {
            f.clock.invalidate().unwrap();
        }
        let now = f.now(if mode == 0 { 6000 } else { 0 });
        assert_eq!(
            a.accept(request, Ok(Reply::Tip(f.tip)), now),
            Err(Error::Stale)
        );
        assert!(matches!(a.advance(now), Err(Error::Stale)));
    }
}

#[test]
fn finish_handoff_cannot_restart_freshness() {
    let mut f = Fixture::new();
    let mut a = f.start(Purpose::Approval);
    loop {
        if matches!(a.stage, Stage::Finish) {
            break;
        }
        if let Progress::Read(request) = a.advance(f.now(0)).unwrap() {
            let reply = f.reply(request.query());
            a.accept(request, reply, f.now(0)).unwrap();
        }
    }
    assert!(matches!(a.advance(f.now(3000)), Err(Error::Stale)));
}

#[test]
fn work_and_memory_bounds_refuse_without_partial_completion() {
    let mut f = Fixture::new();
    let mut a = f.start(Purpose::Approval);
    a.limit = 1;
    assert!(matches!(f.run(&mut a), Err(Error::Bounds)));
    let mut f = Fixture::new();
    let mut a = f.start(Purpose::Observe);
    f.spend(0, 499, 0x53);
    a.bytes = MAX_RETAINED_BYTES;
    assert!(matches!(f.run(&mut a), Err(Error::Bounds)));
    drop(a);
    assert_eq!(f.budget.retained_bytes(), 0);
}

#[test]
fn completed_facts_keep_their_own_reservation_after_acquisition_drop() {
    let mut f = Fixture::new();
    let mut a = f.start(Purpose::Approval);
    let output = f.run(&mut a).unwrap();
    drop(a);
    assert_eq!(f.budget.retained_bytes(), output.memory.charged_bytes());
    assert!(output.fresh(f.now(2999)).is_ok());
    assert_eq!(output.fresh(f.now(3000)), Err(Error::Stale));
    drop(output);
    assert_eq!(f.budget.retained_bytes(), 0);
}

#[test]
fn wrong_reply_kind_and_repeated_request_refuse_the_entire_acquisition() {
    for repeated in [false, true] {
        let mut f = Fixture::new();
        let mut a = f.start(Purpose::Observe);
        let Progress::Read(request) = a.advance(f.now(0)).unwrap() else {
            panic!()
        };
        // Simulate a buggy host retaining an already consumed handle. Public
        // callers cannot clone Request; the runtime also rejects its old serial.
        let old = Request {
            owner: request.owner.clone(),
            serial: request.serial,
            query: Query::Tip,
        };
        if repeated {
            a.accept(request, Ok(Reply::Tip(f.tip)), f.now(0)).unwrap();
            assert_eq!(
                a.accept(old, Ok(Reply::Tip(f.tip)), f.now(0)),
                Err(Error::Binding)
            );
        } else {
            assert_eq!(
                a.accept(request, Ok(Reply::History(vec![])), f.now(0)),
                Err(Error::Binding)
            );
        }
        assert!(matches!(a.advance(f.now(0)), Err(Error::Stale)));
    }
}

#[test]
fn cached_history_work_yields_and_remains_revocable_without_another_rpc() {
    let mut f = Fixture::new();
    let id = f.parents[0].compute_txid();
    f.histories.insert(
        f.parents[0].output[0].script_pubkey.clone(),
        vec![
            History {
                txid: id,
                height: 400
            };
            MAX_HISTORY
        ],
    );
    let mut a = f.start(Purpose::Observe);
    loop {
        if matches!(a.stage, Stage::Entries) && a.row == 1 {
            break;
        }
        if let Progress::Read(request) = a.advance(f.now(0)).unwrap() {
            let reply = f.reply(request.query());
            a.accept(request, reply, f.now(0)).unwrap();
        }
    }
    let issued = a.requests_issued();
    assert!(matches!(a.advance(f.now(0)), Ok(Progress::Yield)));
    assert_eq!(a.row, 2);
    assert_eq!(a.requests_issued(), issued);
    f.gate.revoke();
    assert!(matches!(a.advance(f.now(0)), Err(Error::Stale)));
}

#[test]
fn duplicate_inputs_missing_local_evidence_and_oversized_lists_never_authorize() {
    let mut f = Fixture::new();
    f.parents.push(f.parents[0].clone());
    let inputs = f
        .parents
        .iter()
        .map(|p| Input {
            outpoint: OutPoint::new(p.compute_txid(), 0),
            output: Some(p.output[0].clone()),
        })
        .collect();
    let until = Deadline::after(f.now(0), Duration::from_secs(6)).unwrap();
    assert!(matches!(
        Acquisition::new(
            Txid::from_byte_array([9; 32]),
            inputs,
            Purpose::Approval,
            until,
            MAX_REQUESTS,
            f.gate.clone(),
            MemoryGuard::new_in(f.budget)
        ),
        Err(Error::Bounds)
    ));
    f.parents.pop();
    let mut a = f.start(Purpose::Approval);
    a.inputs[0].output = None;
    assert!(matches!(f.run(&mut a), Err(Error::Unavailable)));
    let mut a = f.start(Purpose::Approval);
    loop {
        if let Progress::Read(request) = a.advance(f.now(0)).unwrap() {
            if matches!(request.query(), Query::Unspent(_)) {
                assert_eq!(
                    a.accept(
                        request,
                        Ok(Reply::Unspent(vec![f.coins[0]; MAX_UNSPENT + 1])),
                        f.now(0)
                    ),
                    Err(Error::Bounds)
                );
                break;
            }
            let reply = f.reply(request.query());
            a.accept(request, reply, f.now(0)).unwrap();
        }
    }
}
