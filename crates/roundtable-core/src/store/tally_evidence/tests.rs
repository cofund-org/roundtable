use super::*;
use crate::motion::{
    tally_checkpoint::{Checkpoint, Delta, Window},
    tally_inventory::Inventory,
    tally_policy::Timing,
};
#[cfg(test)]
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
#[cfg(test)]
fn policy() -> Policy {
    let key = |n| {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
            .x_only_public_key()
            .0
            .serialize()
    };
    Policy {
        network: [1; 32],
        wallet: [2; 32],
        configuration: [3; 32],
        history: [4; 32],
        roster: vec![(key(1), key(2)), (key(3), key(4))],
        relays: vec!["wss://relay.example/".into()],
        page: 128,
        max_page: 1024,
        max_pages: 512,
        max_events: 8192,
        max_bytes: 67108864,
        timeout_ms: 120000,
        timing: Timing::from_interval(600).unwrap(),
    }
}
fn checkpoint(p: &Policy, prior: Option<&Checkpoint>, present: bool, delta: bool) -> Checkpoint {
    let n = prior.map_or(1, |c| c.sequence + 1);
    Checkpoint {
        network: p.network,
        wallet: p.wallet,
        configuration: p.configuration,
        policy: p.id().unwrap(),
        owner: p.roster[1].0,
        sequence: n,
        timestamp: n as u32,
        previous: prior.map_or([0; 32], |c| c.digest().unwrap()),
        runtime: [5; 32],
        attempt: [n as u8; 32],
        context: if delta { [6; 32] } else { [0; 32] },
        plan: if delta { [7; 32] } else { [0; 32] },
        windows: if present {
            vec![Window {
                header: [8; 32],
                count: 4,
                unavailable: if n > 1 { 1 } else { 0 },
            }]
        } else {
            vec![]
        },
        delta: if delta {
            vec![Delta {
                header: [8; 32],
                mask: 1,
            }]
        } else {
            vec![]
        },
    }
}
// Logical tests use opaque fixture seals. Actual seal authentication remains
// covered by the native tests that call the production envelope verifier.
fn head(c: &Checkpoint) -> Head {
    Head::from_authenticated(c.clone(), vec![c.sequence as u8]).unwrap()
}
#[test]
fn retention_keeps_activation_omission_attribution_and_latest_in_any_input_order() {
    let p = policy();
    let a = checkpoint(&p, None, true, false);
    let b = checkpoint(&p, Some(&a), true, true);
    let c = checkpoint(&p, Some(&b), false, false);
    let d = checkpoint(&p, Some(&c), true, false);
    let sid = scope(p.id().unwrap(), 1);
    let incoming = head(&d);
    for old in [
        vec![head(&a), head(&b), head(&c)],
        vec![head(&c), head(&a), head(&b)],
    ] {
        let Selection::Changed {
            keep,
            removed,
            conflict,
            ..
        } = select(&p, 1, &old, &incoming, &BTreeSet::from([[8; 32]])).unwrap()
        else {
            panic!()
        };
        assert!(!conflict);
        assert!(removed.is_empty());
        assert_eq!(keep.len(), 4);
        for c in [&a, &b, &c, &d] {
            assert!(keep.contains(&identity(sid, &head(c)).unwrap()));
        }
        let Selection::Changed { keep, removed, .. } =
            select(&p, 1, &old, &incoming, &BTreeSet::new()).unwrap()
        else {
            panic!()
        };
        assert_eq!(keep, BTreeSet::from([identity(sid, &incoming).unwrap()]));
        assert_eq!(removed.len(), 3);
    }
}
#[test]
fn retention_preserves_fork_evidence_without_proposal_references() {
    let p = policy();
    let a = checkpoint(&p, None, true, false);
    let b = checkpoint(&p, Some(&a), true, true);
    let mut fork = b.clone();
    fork.runtime = [99; 32];
    let sid = scope(p.id().unwrap(), 1);
    let Selection::Changed { keep, conflict, .. } =
        select(&p, 1, &[head(&a), head(&b)], &head(&fork), &BTreeSet::new()).unwrap()
    else {
        panic!()
    };
    assert!(conflict);
    assert!(keep.contains(&identity(sid, &head(&b)).unwrap()));
    assert!(keep.contains(&identity(sid, &head(&fork)).unwrap()));
}

#[test]
fn inventory_retention_keeps_retirement_without_pinning_unbound_delta_history() {
    let p = policy();
    let sid = scope(p.id().unwrap(), 1);
    let active = checkpoint(&p, None, true, false);
    let mut old = vec![head(&active)];
    let mut prior = active.clone();
    // More than MAX_HEADS updates remain bounded: unbound inventory needs the
    // activation and latest cumulative state, not every reservation's delta.
    for _ in 0..MAX_HEADS + 8 {
        let next = checkpoint(&p, Some(&prior), true, true);
        let incoming = head(&next);
        let Selection::Changed { keep, conflict, .. } = select_with_inventory(
            &p,
            1,
            &old,
            &incoming,
            &BTreeSet::new(),
            &BTreeSet::from([[8; 32]]),
        )
        .unwrap() else {
            panic!()
        };
        assert!(!conflict);
        old.push(incoming);
        old.retain(|h| keep.contains(&identity(sid, h).unwrap()));
        assert_eq!(old.len(), 2);
        prior = next;
    }
    let retired = checkpoint(&p, Some(&prior), false, false);
    for c in [&retired, &checkpoint(&p, Some(&retired), true, false)] {
        let incoming = head(c);
        let Selection::Changed { keep, .. } = select_with_inventory(
            &p,
            1,
            &old,
            &incoming,
            &BTreeSet::new(),
            &BTreeSet::from([[8; 32]]),
        )
        .unwrap() else {
            panic!()
        };
        old.push(incoming);
        old.retain(|h| keep.contains(&identity(sid, h).unwrap()));
        assert!(old.iter().any(|h| h.checkpoint() == &active));
        assert!(old.iter().any(|h| h.checkpoint() == &retired));
        assert!(old.len() <= 3);
    }
}
#[test]
fn retention_bounds_scope_and_duplicate_rows_are_checked_before_selection() {
    let p = policy();
    let a = head(&checkpoint(&p, None, true, false));
    assert!(matches!(
        select(&p, 1, &vec![a.clone(); MAX_HEADS + 1], &a, &BTreeSet::new()),
        Err(Error::Bounds)
    ));
    let refs = (0..=MAX_REFERENCES)
        .map(|n| {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            id
        })
        .collect();
    assert!(matches!(select(&p, 1, &[], &a, &refs), Err(Error::Bounds)));
    assert!(matches!(
        select(&p, 1, &[a.clone(), a.clone()], &a, &BTreeSet::new()),
        Err(Error::Binding)
    ));
    assert!(matches!(
        select(&p, 0, &[], &a, &BTreeSet::new()),
        Err(Error::Binding)
    ));
    assert!(matches!(
        select(&p, 1, &[a.clone()], &a, &BTreeSet::new()),
        Ok(Selection::Duplicate)
    ));
}
#[test]
fn inventory_codec_preserves_framing_and_checks_authenticated_callback_binding() {
    let p = policy();
    let c = checkpoint(&p, None, true, false);
    let h = Head::from_authenticated(c.clone(), vec![7, 8, 9]).unwrap();
    let mut inventory = Inventory::default();
    assert_eq!(inventory.encode().unwrap(), [vec![1], vec![0; 13]].concat());
    inventory.observe_head(h.clone()).unwrap();
    let expected = [
        vec![1],
        3u32.to_be_bytes().to_vec(),
        vec![7, 8, 9],
        vec![0; 9],
    ]
    .concat();
    assert_eq!(inventory.encode().unwrap(), expected);
    let mut calls = 0;
    let decoded = Inventory::decode(&expected, &p, 1, 0, |seal| {
        calls += 1;
        assert_eq!(seal, [7, 8, 9]);
        Ok(h.clone())
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert_eq!(decoded.encode().unwrap(), expected);
    assert!(
        Inventory::decode(&expected, &p, 1, 0, |_| Head::from_authenticated(
            c.clone(),
            vec![9]
        ))
        .is_err()
    );
    assert!(Inventory::decode(&expected, &p, 0, 1, |_| Ok(h.clone())).is_err());
    assert!(Inventory::decode(&expected, &p, 1, 0, |_| Err(Error::Proof)).is_err());
}
