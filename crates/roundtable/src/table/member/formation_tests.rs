use super::*;
use std::str::FromStr;

#[path = "bulk_recovery_tests.rs"]
mod bulk_recovery;
#[path = "proposal_deadline_tests.rs"]
mod proposal_deadline_tests;
#[path = "proposal_repair_tests.rs"]
mod proposal_repair_tests;
#[path = "operating_fixture.rs"]
pub(super) mod operating;
#[path = "recovery_tests.rs"]
mod recovery;

#[path = "status_observation_tests.rs"]
mod status_observation_tests;

pub(super) const NOW: u64 = 1_789_000_000;

fn account(seed: u8) -> AccountKey {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(bitcoin::Network::Regtest, &[seed; 32]).unwrap();
    let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
    AccountKey::new(
        master.fingerprint(&secp),
        path.clone(),
        master.derive_priv(&secp, &path).unwrap(),
    )
}

fn layout(label: &str) -> StoreLayout {
    let dir = std::env::temp_dir().join(format!(
        "mdk-authorized-formation-{label}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    StoreLayout::beside(&dir, "table")
}

#[test]
fn both_relay_sets_enforce_endpoint_count_and_connector_bounds() {
    let valid = vec!["wss://example.com/".to_owned()];
    for bad in [
        Vec::new(),
        vec![valid[0].clone(); 2],
        vec!["https://example.com/".into()],
        vec!["wss://example.com/\n".into()],
    ] {
        assert!(RelaySets::new(valid.clone(), bad.clone()).is_err());
        assert!(RelaySets::new(bad, valid.clone()).is_err());
    }
    let large = (0..8)
        .map(|i| format!("wss://relay{i}.example/{}", "a".repeat(220)))
        .collect::<Vec<_>>();
    assert!(RelaySets::new(large.clone(), valid).is_ok());
    assert!(RelaySets::new(large.clone(), large).is_ok());
    let limit = crate::websocket::MAX_CONNECTOR_RELAY_URL_BYTES;
    let prefix = "wss://example.com/";
    let at_limit = format!("{prefix}{}", "a".repeat(limit - prefix.len()));
    assert!(RelaySets::new(vec![at_limit.clone()], vec![at_limit.clone()]).is_ok());
    assert!(RelaySets::new(vec![at_limit.clone()], vec![format!("{at_limit}x")]).is_err());
    let too_many = (0..9)
        .map(|i| format!("wss://relay{i}.example/"))
        .collect::<Vec<_>>();
    assert!(RelaySets::new(too_many, vec!["wss://example.com/".into()]).is_err());
}
