//! Optional advertisement pressure must not reset activated nonce supply.
use super::*;

#[test]
fn tally_optional_advertisement_waits_for_space_and_resumes_same_window_both_schemes() {
    for musig in [false, true] {
        for saved in [false, true] {
            let (mut members, layouts, wallet, _) = setup_mode(musig);
            let history = Arc::new(Mutex::new(History::default()));
            attach(&mut members, &history);
            let m = &mut members[1];
            let mut now = NOW;
            let mut activated = None;
            for _ in 0..100 {
                now += 1;
                tick(m, &wallet, &history, None, now);
                activated = m
                    .ledger
                    .tally_supply()
                    .unwrap()
                    .windows
                    .values()
                    .find(|w| {
                        w.activated.is_some()
                            && !w.retired
                            && m.ledger.fixed_own_offer(w.allocation).unwrap().is_none()
                    })
                    .cloned();
                if activated.is_some() {
                    break;
                }
            }
            let activated = activated.expect("real activation before advisory advertisement");
            if saved {
                let payload = Payload::FixedSigning {
                    wallet_id: m.identity.wallet_id,
                    unsigned_txid: Txid::all_zeros(),
                    body: activated.offer.clone(),
                };
                let seal = crate::envelope::build::build_seal(
                    &m.stream,
                    &m.seal,
                    &payload,
                    &m.identity.wallet_id,
                    now,
                    &mut m.runtime,
                )
                .unwrap();
                let opened =
                    crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &seal)
                        .unwrap();
                let offer = crate::motion::tally_nonce::Offer::decode(&activated.offer).unwrap();
                m.ledger.tally_save_own_offer(&offer, &opened).unwrap();
            }
            let original = m.ledger.fixed_own_offer(activated.allocation).unwrap();
            assert_eq!(original.is_some(), saved);
            let windows = m.ledger.nonce_windows().unwrap();
            let supply = m.ledger.tally_supply().unwrap();
            let capture = crate::motion::signing_context::private_entry_observer::Capture::start();
            m.ledger.connection().execute_batch("CREATE TABLE optional_supply_pressure(body BLOB NOT NULL) STRICT; INSERT INTO optional_supply_pressure VALUES(zeroblob(58720256));").unwrap();
            assert_eq!(
                m.ledger.preflight_optional_sql(1),
                Err(LedgerError::Capacity)
            );
            for _ in 0..3 {
                now += 1;
                tick(m, &wallet, &history, None, now);
                assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
                assert_eq!(m.ledger.tally_supply().unwrap(), supply);
                assert_eq!(
                    m.ledger.fixed_own_offer(activated.allocation).unwrap(),
                    original
                );
                assert!(!m.ledger.fixed_offer_is_owed(activated.allocation).unwrap());
                assert!(!m.storage_pending());
                assert!(capture.entries().is_empty());
            }
            m.ledger
                .connection()
                .execute("DELETE FROM optional_supply_pressure", [])
                .unwrap();
            now += 1;
            tick(m, &wallet, &history, None, now);
            assert!(m.ledger.fixed_offer_is_owed(activated.allocation).unwrap());
            let published = m
                .ledger
                .fixed_own_offer(activated.allocation)
                .unwrap()
                .unwrap();
            assert_eq!(published.0, activated.offer);
            if let Some(original) = original {
                assert_eq!(published, original);
            }
            assert_eq!(m.ledger.nonce_windows().unwrap(), windows);
            assert_eq!(m.ledger.tally_supply().unwrap(), supply);
            assert!(capture.entries().is_empty());
            cleanup(members, layouts);
        }
    }
}
