//! Process-local qualification of fresh proposer signing, not cosigner entry.
//! Nothing here grants authority, persists, resets, or restores an observation.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};
type Id = [u8; 32];
type Key = (u8, Id);
#[derive(Default)]
struct Plan {
    hits: [u64; 2],
    components: BTreeSet<(u32, u8)>,
    nonces: BTreeSet<[u8; 66]>,
}
struct State {
    totals: [u64; 3],
    plans: BTreeMap<Key, Plan>,
    manifests: BTreeMap<Key, (Id, u64)>,
}
static STATE: Mutex<State> = Mutex::new(State {
    totals: [0; 3],
    plans: BTreeMap::new(),
    manifests: BTreeMap::new(),
});

/// Public identity carried only by the fresh proposer backend invocation.
pub(crate) struct Component {
    key: Key,
    component: (u32, u8),
    nonce: [u8; 66],
}
impl Component {
    pub(crate) fn new(author: u8, plan: Id, group: u32, input: u8, nonce: [u8; 66]) -> Self {
        Self {
            key: (author, plan),
            component: (group, input),
            nonce,
        }
    }
    pub(crate) fn entered(&self) {
        let mut state = STATE.lock().unwrap();
        state.totals[0] += 1;
        let plan = state.plans.entry(self.key).or_default();
        plan.hits[0] += 1;
        plan.components.insert(self.component);
        plan.nonces.insert(self.nonce);
    }
    pub(crate) fn computed(&self) {
        let mut state = STATE.lock().unwrap();
        state.totals[1] += 1;
        state.plans.entry(self.key).or_default().hits[1] += 1;
    }
}

pub(crate) fn bind(author: u8, plan: Id, manifest: Id) {
    let mut state = STATE.lock().unwrap();
    let entry = state
        .manifests
        .entry((author, manifest))
        .or_insert((plan, 0));
    assert_eq!(
        entry.0, plan,
        "one manifest cannot name different proposer plans"
    );
}

/// One newly committed public vector, not one durable write per signature.
/// A public recovery may save without having entered a backend in this process.
pub(crate) fn saved(author: u8, plan: Id, manifest: Id) {
    let mut state = STATE.lock().unwrap();
    state.totals[2] += 1;
    let entry = state
        .manifests
        .entry((author, manifest))
        .or_insert((plan, 0));
    assert_eq!(entry.0, plan);
    entry.1 += 1;
}

/// Totals [backend entry, verified return, vector save], then the same counts
/// for the manifest's plan, then distinct (group,input) and public-nonce counts.
/// Every attempted computation for that plan is counted, including failed prior
/// attempts; these are not inferred from the resulting signature vector. A new
/// process has zero private counts even if it recovers an old public result.
pub fn hits(author: u8, manifest: Id) -> [u64; 8] {
    let state = STATE.lock().unwrap();
    let mut out = [0; 8];
    out[..3].copy_from_slice(&state.totals);
    if let Some((plan, saves)) = state.manifests.get(&(author, manifest)) {
        out[5] = *saves;
        if let Some(plan) = state.plans.get(&(author, *plan)) {
            out[3..5].copy_from_slice(&plan.hits);
            out[6] = plan.components.len() as u64;
            out[7] = plan.nonces.len() as u64;
        }
    }
    out
}
