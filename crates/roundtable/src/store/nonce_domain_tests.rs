use super::*;
#[path = "nonce_domain_async_tests.rs"]
mod async_domain;
#[path = "nonce_domain_read_tests.rs"]
mod reads;
use crate::motion::tally_codec::Id;
use crate::store::blob_format::Kind;
use crate::{
    motion::{tally_nonce::Header, tally_policy::Policy},
    socket::seams::Entropy,
    store::{
        orderings::Ledger,
        proposal_journal::{JournalIndex, Record as Journal},
    },
    table::{member::OsEntropy, seams::StoreLayout},
};
use bitcoin::{hex::FromHex, secp256k1::SecretKey};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

fn bytes(value: &Value) -> Vec<u8> {
    Vec::<u8>::from_hex(value.as_str().unwrap()).unwrap()
}
fn id(value: &Value) -> Id {
    bytes(value).try_into().unwrap()
}
fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/tally/binding-vectors.json"
    ))
    .unwrap()
}
fn policy() -> Policy {
    let fixture: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json")).unwrap();
    Policy::decode(&bytes(&fixture["profiles"][0]["policy_bytes"])).unwrap()
}
fn owner() -> SecretKey {
    SecretKey::from_slice(&bytes(&vectors()["vectors"][0]["fixture_seal_secret"])).unwrap()
}
struct Counter(u8);
impl Entropy for Counter {
    fn fill(&mut self, output: &mut [u8]) -> Option<()> {
        self.0 += 1;
        output.fill(self.0);
        Some(())
    }
}
struct NoEntropy;
impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Option<()> {
        None
    }
}
struct Root(PathBuf);
impl Root {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!(
            "tally-domain-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn layout(&self) -> StoreLayout {
        StoreLayout::beside(&self.0, "member")
    }
}
impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn tally_nonce_domain_matches_all_reference_seed_and_tag_vectors() {
    let rows = vectors();
    for v in rows["vectors"].as_array().unwrap() {
        let secret = Secret::fixture(id(&v["fixture_nonce_secret"]));
        let owner = SecretKey::from_slice(&bytes(&v["fixture_seal_secret"])).unwrap();
        let h = Header::decode(&bytes(&v["header"])).unwrap();
        let mut p = policy();
        p.configuration = h.configuration;
        let index = v["index"].as_u64().unwrap() as u8;
        assert_eq!(secret.id(), id(&v["domain"]));
        assert_eq!(
            *secret.nonce_seed(&owner, &h, &p, index).unwrap(),
            id(&v["seed"])
        );
        assert_eq!(
            secret.resource_tag(&owner, &h, &p, index).unwrap(),
            id(&v["tag"])
        );
        for index in [h.count, 255] {
            assert!(secret.nonce_seed(&owner, &h, &p, index).is_err());
        }
        assert!(secret
            .nonce_seed(&SecretKey::from_slice(&[7; 32]).unwrap(), &h, &p, 0)
            .is_err());
        assert!(Secret::fixture([8; 32])
            .nonce_seed(&owner, &h, &p, 0)
            .is_err());
        let before = secret.nonce_seed(&owner, &h, &p, 0).unwrap();
        // Coherent policy/header relabeling changes the actual secret-derived seed.
        p.timing.lifetime += 1;
        let mut changed = h.clone();
        changed.policy = p.id().unwrap();
        changed.expires_height += 1;
        assert_ne!(
            *secret.nonce_seed(&owner, &changed, &p, 0).unwrap(),
            *before
        );
        assert!(secret.nonce_seed(&owner, &h, &p, 0).is_err());
    }
}

#[test]
fn tally_nonce_domain_encryption_binds_custody_scope_and_local_history() {
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let secret = Secret::fixture([42; 32]);
    let sealed = secret
        .seal(&scope, [1; 32], &owner(), &mut Counter(10))
        .unwrap();
    assert!(!sealed.windows(32).any(|w| w == [42; 32]));
    assert_eq!(
        Secret::open(&sealed, &scope, [1; 32], &owner(), secret.id())
            .unwrap()
            .id(),
        secret.id()
    );
    assert!(Secret::open(&sealed, &scope, [2; 32], &owner(), secret.id()).is_err());
    let mut changed = scope.clone();
    changed.configuration[0] ^= 1;
    assert!(Secret::open(&sealed, &changed, [1; 32], &owner(), secret.id()).is_err());
    assert!(Secret::open(&sealed, &scope, [1; 32], &owner(), [9; 32]).is_err());
    let mut corrupt = sealed;
    corrupt[40] ^= 1;
    assert!(Secret::open(&corrupt, &scope, [1; 32], &owner(), secret.id()).is_err());
    assert_eq!(format!("{secret:?}"), "NonceDomain(<redacted>)");
    assert!(Secret::fresh(&mut NoEntropy).is_err());
}

#[test]
fn tally_nonce_domain_survives_reopen_and_protected_journal_rotation() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let first = ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap();
    let position = ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap();
    assert_eq!(
        ledger
            .initialize_nonce_domain(&scope, &owner(), &mut NoEntropy)
            .unwrap()
            .id(),
        first.id()
    );
    assert_eq!(
        ledger.with_journal_index(|i| Ok(i.next_sequence)).unwrap(),
        position,
        "restart does not create another domain"
    );
    assert!(ledger.checkpoint_journal_for_test().unwrap());
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert_eq!(
        ledger.nonce_domain(&scope, &owner()).unwrap().unwrap().id(),
        first.id()
    );
    // Journal rotation preserves references and cleanup retains the encrypted object.
    let index = ledger.with_journal_index(|i| Ok(i.clone())).unwrap();
    let roundtrip =
        crate::store::journal_state::decode(&crate::store::journal_state::encode(&index).unwrap())
            .unwrap();
    assert_eq!(roundtrip.nonce_domains, index.nonce_domains);
    let encoded = crate::store::journal_state::encode(&index).unwrap();
    assert!(!encoded.windows(32).any(|w| w == [31; 32]));
}

#[test]
fn tally_nonce_domain_missing_object_never_recreates_old_supply() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap();
    drop(ledger);
    std::fs::remove_dir_all(&layout.signing).unwrap();
    // Public recovery can still open. The protected domain reference remains,
    // so loss never becomes permission to create a replacement under this scope.
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(ledger.nonce_domain(&scope, &owner()).is_err());
    assert!(ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(50))
        .is_err());
    assert_eq!(
        ledger
            .with_journal_index(|i| Ok(i.nonce_domains.domains.len()))
            .unwrap(),
        1
    );
    assert!(ledger.checkpoint_journal_for_test().unwrap());
}

#[test]
fn tally_nonce_domain_new_import_history_gets_fresh_material_and_rejects_old_ciphertext() {
    let a = Root::new();
    let b = Root::new();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut first = Ledger::open(&a.layout(), &mut OsEntropy).unwrap();
    let mut imported = Ledger::open(&b.layout(), &mut OsEntropy).unwrap();
    let old = first
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(40))
        .unwrap();
    let fresh = imported
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(60))
        .unwrap();
    assert_ne!(old.id(), fresh.id());
    let cipher = old
        .seal(&scope, first.history_identity(), &owner(), &mut Counter(80))
        .unwrap();
    assert!(Secret::open(
        &cipher,
        &scope,
        imported.history_identity(),
        &owner(),
        old.id()
    )
    .is_err());
}

#[test]
fn tally_nonce_domain_records_cannot_replace_or_alias_a_committed_domain() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
        .unwrap();
    let record = ledger
        .with_journal_index(|i| Ok(i.nonce_domains.domains[&scope.id()].clone()))
        .unwrap();
    let journal = Journal::NonceDomain(record.clone());
    assert!(journal.encode().unwrap().len() <= crate::store::log::MAX_PAYLOAD_BYTES);
    assert_eq!(
        Journal::decode(&journal.encode().unwrap()),
        Some(journal.clone())
    );
    assert!(journal.authorization().is_none());
    assert!(journal.payment_txid().is_none());
    let mut index = JournalIndex::empty();
    index.absorb(journal.clone()).unwrap();
    assert!(index.absorb(journal).is_none());
    let mut alias = record;
    alias.scope = [99; 32];
    assert!(index.absorb(Journal::NonceDomain(alias)).is_none());
}

#[test]
fn tally_nonce_domain_orphan_before_journal_commit_is_never_adopted() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    let orphan = Secret::fresh(&mut Counter(30)).unwrap();
    let ciphertext = orphan
        .seal(
            &scope,
            ledger.history_identity(),
            &owner(),
            &mut Counter(40),
        )
        .unwrap();
    let blobs =
        crate::store::signing_blobs::Blobs::open(&layout.signing, ledger.history_identity(), true)
            .unwrap();
    let (reference, body) = blobs
        .encode(orphan.id(), Kind::NonceDomain, &ciphertext)
        .unwrap();
    blobs.install(&reference, &body).unwrap();
    drop(blobs);
    drop(ledger);
    // This is the durable filesystem prefix of interruption before the journal append.
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_none());
    let fresh = ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(50))
        .unwrap();
    assert_ne!(fresh.id(), orphan.id());
    let blobs =
        crate::store::signing_blobs::Blobs::open(&layout.signing, ledger.history_identity(), false)
            .unwrap();
    assert!(blobs.read(&reference).is_err());
}

#[test]
fn tally_nonce_domain_quota_failure_creates_no_protected_reference() {
    let root = Root::new();
    let layout = root.layout();
    let scope = Scope::from_policy(&policy(), 1).unwrap();
    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    ledger.signing_limits = crate::store::signing_blobs::Limits { quota: 0, files: 0 };
    assert!(ledger
        .initialize_nonce_domain(&scope, &owner(), &mut Counter(30))
        .is_err());
    drop(ledger);
    let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
    assert!(ledger.nonce_domain(&scope, &owner()).unwrap().is_none());
}
