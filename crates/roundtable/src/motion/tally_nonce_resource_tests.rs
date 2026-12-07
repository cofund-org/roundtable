//! Actual gate/backends in a fresh process: the bounded observer is never reset.
use super::*;
use crate::table::cut::nonce_resources as observed;

fn component(f: &Fixture) -> observed::Component {
    let plan = f.checked.plan(1, &own_groups(&f.checked, 1)).unwrap();
    let id = plan.id().unwrap();
    let act = f.ledger.borrow().fixed_act(id).unwrap();
    let state = act.tally.unwrap();
    let c = state.components[0];
    let header = state.bindings[c.binding as usize].header;
    let offer = f
        .checked
        .manifest
        .offers
        .iter()
        .find_map(|offer| match offer {
            sign_protocol::ManifestOffer::Tally(offer) if offer.header.id().unwrap() == header => {
                Some(offer)
            }
            _ => None,
        })
        .unwrap();
    observed::Component {
        author: 1,
        manifest: plan.manifest,
        plan: id,
        ordinal: 0,
        group: c.group,
        input: c.input,
        header,
        index: c.index,
        tag: offer.tags[c.index as usize],
        policy: state.policy,
        owner: state.owner,
    }
}

#[test]
fn tally_nonce_resources_observe_real_backends_and_refused_or_public_paths() {
    const CHILD: &str = "BITCOIN_MDK_NONCE_RESOURCE_OBSERVER_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::tally_nonce_resources_observe_real_backends_and_refused_or_public_paths"
        );
        let test = name.split_once("::").unwrap().1;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return;
    }
    assert!(observed::snapshot().unwrap().is_empty());
    for scheme in [
        Scheme::Musig2,
        Scheme::Frost,
    ] {
        // Revocation or original confirmation expiry after durable confirmation
        // must not reach the backend observer. No time budget is extended.
        for expired in [false, true] {
            let f = Fixture::new(scheme, 2, 2, 1);
            let (_writer, mut private) = f.confirmed_private().unwrap();
            let before = observed::snapshot().unwrap();
            let capture = private_entry_observer::Capture::start();
            if expired {
                private.test_expire_confirmation();
            } else {
                f.owner.close();
            }
            let domain = f.domain();
            assert!(private
                .step(
                    &mut f.ledger.borrow_mut(),
                    &f.checked,
                    Signer {
                        source: &factory(&f.rig, 1),
                        domain: &domain
                    },
                    &chain_view(100, &[100])
                )
                .is_err());
            assert_eq!(observed::snapshot().unwrap(), before);
            assert!(capture.entries().is_empty());
        }

        // The real gated success supplies every attribution field, actual public
        // nonce, verified return and durable result. Public recovery adds no call.
        let f = Fixture::new(scheme, 2, 2, 1);
        let before = observed::snapshot().unwrap();
        let capture = private_entry_observer::Capture::start();
        let saved = f.sign_components(1).unwrap().unwrap();
        let expected = component(&f);
        let after = observed::snapshot().unwrap();
        assert_eq!(&after[..before.len()], before.as_slice());
        assert_eq!(after.len(), before.len() + 1);
        let actual = after.last().unwrap();
        assert_eq!(actual.call, after.len() as u64);
        assert_eq!(actual.component, expected);
        assert!(actual.verified);
        assert_eq!(capture.entries(), vec![(1, actual.nonce)]);
        let body = f
            .ledger
            .borrow()
            .fixed_read(saved.result.as_ref().unwrap())
            .unwrap();
        drop(capture);
        let Fixture {
            checked,
            layout,
            ledger,
            owner,
            ..
        } = f;
        drop(owner);
        drop(ledger);
        let mut reopened = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let replay =
            tally_signing::recover_complete(&mut reopened, &checked, 1, &own_groups(&checked, 1))
                .unwrap()
                .unwrap();
        assert_eq!(
            reopened
                .fixed_read(replay.result.as_ref().unwrap())
                .unwrap(),
            body
        );
        assert_eq!(observed::snapshot().unwrap(), after);
        drop(reopened);

        // Exercise the wallet-owned signer with a nonce from a different seat.
        // The public session must reject it without reporting a verified call.
        let f = Fixture::new(scheme, 2, 2, 1);
        let (_writer, _private) = f.confirmed_private().unwrap();
        let attribution = component(&f);
        let nonce = factory(&f.rig, 0)
            .backend_nonce(scheme, 1, &[153; 32], b"wrong-wallet test")
            .unwrap();
        let actual_pair = nonce.public();
        let session = &f.checked.sessions[&(attribution.group, attribution.input)];
        let before = observed::snapshot().unwrap();
        let capture = private_entry_observer::Capture::start();
        {
            let other_scheme = if scheme == Scheme::Musig2 {
                Scheme::Frost
            } else {
                Scheme::Musig2
            };
            let other = fixture(other_scheme, 2, 2, 0, 1);
            let mismatched = factory(&other, 1)
                .backend_nonce(other_scheme, 0, &[154; 32], b"wrong-scheme test")
                .unwrap();
            assert_eq!(
                session.sign_observed(
                    1,
                    mismatched,
                    None,
                    Some(attribution.clone())
                ),
                Err(Error::Binding)
            );
            assert_eq!(observed::snapshot().unwrap(), before);
            assert!(capture.entries().is_empty());
        }
        assert_eq!(
            session.sign_observed(
                1,
                nonce,
                None,
                Some(attribution.clone())
            ),
            Err(Error::Crypto)
        );
        let after = observed::snapshot().unwrap();
        assert_eq!(&after[..before.len()], before.as_slice());
        assert_eq!(after.len(), before.len() + 1);
        assert_eq!(
            after.last().unwrap(),
            &observed::Invocation {
                call: after.len() as u64,
                component: attribution,
                nonce: actual_pair,
                verified: false,
            }
        );
        assert_eq!(capture.entries(), vec![(1, actual_pair)]);
    }
}
