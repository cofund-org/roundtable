//! Non-shipping observations of successful authenticated session-head reads.
//! Disabled until explicitly queried. No storage reads, freshness claims,
//! signing authority, reset, or protocol state are supplied by this observer.
use super::publication_observer::Unavailable;
use crate::{
    motion::{
        tally_codec::Id, tally_inventory::Head, tally_policy::Policy, tally_witness::MAX_HEADS,
    },
    socket::event::lower_hex,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};

const MAX_SCOPES: usize = 256;
const MAX_JSON: usize = 4 * 1024 * 1024;
type Scope = (Id, Id, u8);

#[derive(Clone, Debug, Eq, PartialEq)]
struct Read {
    member: Id,
    incomplete: bool,
    heads: Vec<Id>,
    ordinal: u64,
}

struct State {
    invalid: bool,
    total: u64,
    scopes: BTreeMap<Scope, Read>,
}
impl State {
    const fn new() -> Self {
        Self {
            invalid: false,
            total: 0,
            scopes: BTreeMap::new(),
        }
    }
    fn observe(&mut self, scope: Scope, mut value: Read) {
        if self.invalid {
            return;
        }
        if scope.0 == [0; 32]
            || scope.1 == [0; 32]
            || scope.2 >= 20
            || value.member == [0; 32]
            || value.heads.len() > MAX_HEADS
            || value.heads.iter().any(|h| *h == [0; 32])
            || (!self.scopes.contains_key(&scope) && self.scopes.len() >= MAX_SCOPES)
            || self
                .scopes
                .get(&scope)
                .is_some_and(|old| old.member != value.member)
        {
            self.invalid = true;
            return;
        }
        value.heads.sort();
        if value.heads.windows(2).any(|w| w[0] == w[1]) {
            self.invalid = true;
            return;
        }
        let Some(next) = self.total.checked_add(1) else {
            self.invalid = true;
            return;
        };
        self.total = next;
        value.ordinal = next;
        self.scopes.insert(scope, value);
    }
    fn json(&self) -> Result<Value, ()> {
        if self.invalid {
            return Err(());
        }
        let scopes = self
            .scopes
            .iter()
            .map(|((wallet, policy, owner), r)| {
                json!({
                    "wallet":lower_hex(wallet), "policy":lower_hex(policy), "owner":owner,
                    "member":lower_hex(&r.member), "incomplete":r.incomplete, "read":r.ordinal,
                    "heads":r.heads.iter().map(|h| lower_hex(h)).collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({"version":1,"complete":true,"total_reads":self.total,"scopes":scopes}))
    }
}

static ENABLED: AtomicBool = AtomicBool::new(false);
static OBSERVER: Mutex<State> = Mutex::new(State::new());

/// Called only after the ordinary store read has authenticated every retained
/// head and checked current row identities and the incomplete marker.
pub(crate) fn record(policy: &Policy, owner: u8, incomplete: bool, heads: &[Head]) {
    if !ENABLED.load(Ordering::Acquire) {
        return;
    }
    let value = (|| {
        let member = policy.roster.get(usize::from(owner)).ok_or(())?.0;
        let pid = policy.id().map_err(|_| ())?;
        let digests = heads
            .iter()
            .map(|h| {
                let c = h.checkpoint();
                if c.wallet != policy.wallet || c.policy != pid || c.owner != member {
                    return Err(());
                }
                c.digest().map_err(|_| ())
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok((
            (policy.wallet, pid, owner),
            Read {
                member,
                incomplete,
                heads: digests,
                ordinal: 0,
            },
        ))
    })();
    if let Ok(mut state) = OBSERVER.lock() {
        match value {
            Ok((scope, row)) => state.observe(scope, row),
            Err(()) => state.invalid = true,
        }
    }
}

/// Enables observation for this process and returns the latest successful read
/// of each bounded scope since enabling. An empty set is not proof of no history.
/// Ordinals track successful reads, not durable commits or current permission.
pub fn snapshot_json() -> Result<String, Unavailable> {
    ENABLED.store(true, Ordering::Release);
    let encoded = OBSERVER
        .lock()
        .map_err(|_| Unavailable)?
        .json()
        .map_err(|_| Unavailable)?
        .to_string();
    if encoded.len() > MAX_JSON {
        Err(Unavailable)
    } else {
        Ok(encoded)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(heads: Vec<Id>) -> Read {
        Read {
            member: [3; 32],
            incomplete: false,
            heads,
            ordinal: 0,
        }
    }
    #[test]
    fn latest_successful_read_preserves_scope_incomplete_and_actual_removal() {
        let mut s = State::new();
        let scope = ([1; 32], [2; 32], 1);
        s.observe(scope, row(vec![[5; 32], [4; 32]]));
        let first = s.json().unwrap();
        assert_eq!(
            first["scopes"][0]["heads"],
            json!([lower_hex(&[4; 32]), lower_hex(&[5; 32])])
        );
        let mut next = row(vec![[5; 32]]);
        next.incomplete = true;
        s.observe(scope, next);
        s.observe(([6; 32], [2; 32], 1), row(vec![]));
        let value = s.json().unwrap();
        assert_eq!(value["total_reads"], 3);
        assert_eq!(value["scopes"].as_array().unwrap().len(), 2);
        assert_eq!(value["scopes"][0]["read"], 2);
        assert_eq!(value["scopes"][0]["incomplete"], true);
        assert_eq!(value["scopes"][0]["heads"], json!([lower_hex(&[5; 32])]));
        assert_eq!(first["scopes"][0]["read"], 1);
    }
    #[test]
    fn overflow_duplicates_and_member_changes_make_observation_sticky_unavailable() {
        let scope = ([1; 32], [2; 32], 1);
        for failure in 0..5 {
            let mut s = State::new();
            s.observe(scope, row(vec![]));
            match failure {
                0 => s.observe(scope, row(vec![[4; 32], [4; 32]])),
                1 => {
                    s.total = u64::MAX;
                    s.observe(scope, row(vec![]));
                }
                2 => {
                    let mut changed = row(vec![]);
                    changed.member = [9; 32];
                    s.observe(scope, changed);
                }
                3 => s.observe(scope, row(vec![[4; 32]; MAX_HEADS + 1])),
                _ => {
                    for n in 0..MAX_SCOPES {
                        let mut wallet = [7; 32];
                        wallet[..8].copy_from_slice(&(n as u64).to_be_bytes());
                        s.observe((wallet, [2; 32], 1), row(vec![]));
                    }
                }
            }
            assert!(s.json().is_err());
            s.observe(scope, row(vec![]));
            assert!(s.json().is_err());
        }
    }
}
