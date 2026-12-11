//! Real member commands and authenticated seals over deterministic threshold
//! fixtures. Formation and node-backed transaction qualification have own suites.
#[path = "frost_relay_tests.rs"]
mod relay;
use super::super::{AccountKey, Identity, Member, OsEntropy};
use super::*;
use crate::{
    crypto::stream::{Plane, StreamKey},
    motion::frost_scope::Scope,
    store::orderings::Ledger,
    table::{
        seams::{BroadcastOutcome, ChainSnapshot, ResolvedInput, StoreLayout},
    },
};
use crate::{envelope::payload::Payload, store::orderings::LedgerError, table::seams::ChainView};
use bitcoin::hashes::Hash;
use bitcoin::{
    absolute,
    bip32::{DerivationPath, Xpriv},
    secp256k1::{PublicKey, Secp256k1, SecretKey},
    transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use roundtable_core::spend_verification::frost::{SecretShare, ThresholdInfo};
use roundtable_core::spend_verification::script::{frost::RangedFrost, Keychain};
use std::collections::BTreeMap;
use std::{
    str::FromStr,
    sync::atomic::{AtomicUsize, Ordering},
};
const NOW: u64 = 1_789_750_000;
struct Wallet(ResolvedInput);
impl WalletView for Wallet {
    fn resolve(&self, p: &OutPoint) -> Option<ResolvedInput> {
        (*p == self.0.outpoint).then(|| self.0.clone())
    }
}
struct Chain;
impl ChainView for Chain {
    fn observe(&self, _: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: 100,
            confirmations: 0,
            spender: None,
            spender_confirmations: None,
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
        BroadcastOutcome::Accepted
    }
}
fn scalar(n: u16) -> [u8; 32] {
    let mut b = [0; 32];
    b[30..].copy_from_slice(&n.to_be_bytes());
    b
}
fn setup() -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    setup_threshold(2)
}
fn setup_threshold(threshold: u16) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    setup_quorum(threshold, if threshold == 2 { 3 } else { 5 })
}
fn setup_quorum(threshold: u16, count: usize) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    setup_profile(threshold, count, false)
}
fn setup_profile(
    threshold: u16,
    count: usize,
    musig: bool,
) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    setup_profile_with_relays(threshold, count, musig, vec!["ws://127.0.0.1:1/".into()])
}

fn setup_profile_with_relays(
    threshold: u16,
    count: usize,
    musig: bool,
    relays: Vec<String>,
) -> (Vec<Member>, Vec<StoreLayout>, Wallet, Psbt) {
    assert!(!musig || usize::from(threshold) == count);
    crate::table::nonce_marker::ensure_for_this_thread();
    let shares = (1..=count)
        .map(|x| {
            7 + 11 * x as u16
                + if threshold == 3 {
                    13 * (x * x) as u16
                } else {
                    0
                }
        })
        .collect::<Vec<_>>();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let run = NEXT.fetch_add(1, Ordering::Relaxed);
    let secp = Secp256k1::new();
    let pk = |n| {
        PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&scalar(n)).unwrap()).serialize()
    };
    let policy = if musig {
        None
    } else {
        Some(
            RangedFrost::new(
                bitcoin::Network::Regtest,
                ThresholdInfo::new(
                    threshold as u32,
                    pk(7),
                    shares.iter().map(|s| pk(*s)).collect(),
                )
                .unwrap(),
            )
            .unwrap(),
        )
    };
    let scope = Scope {
        profile: [1; 32],
        chain: [2; 32],
        wallet: [3; 32],
        policy: [4; 32],
        epoch: 0,
    };
    let seals = (11..11 + count as u16)
        .map(|n| SecretKey::from_slice(&scalar(n)).unwrap())
        .collect::<Vec<_>>();
    let mut members = Vec::new();
    let mut layouts = Vec::new();
    for seat in 0..count {
        let home =
            std::env::temp_dir().join(format!("frost-member-{}-{run}-{seat}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        let layout = StoreLayout::beside(&home, "member");
        let master = Xpriv::new_master(bitcoin::Network::Regtest, &[seat as u8 + 21; 32]).unwrap();
        let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
        let account = AccountKey::new(
            master.fingerprint(&secp),
            path.clone(),
            master.derive_priv(&secp, &path).unwrap(),
        );
        let mut member = Member::threshold_fixture(
            &layout,
            Identity {
                session_id: [5; 32],
                wallet_id: [3; 32],
                network: crate::Network::Regtest,
                members: count,
                threshold,
                my_slot: seat as u8,
                table_created: NOW - 3600,
            },
            account,
            &seals,
            [6; 32],
            [4; 32],
            relays.clone(),
            "FROST test",
            NOW,
        );
        member.operating_policy = policy
            .clone()
            .map(|p| OperatingPolicy::KeyPath(KeyPathPolicy::Frost(p)));
        member.frost_scope = policy.as_ref().map(|_| scope.clone());
        member.frost_share = policy.as_ref().map(|_| {
            std::sync::Arc::new(SecretShare::from_bytes(scalar(shares[seat])).unwrap())
                as std::sync::Arc<dyn crate::wallet_signer::FrostWallet>
        });
        members.push(member);
        layouts.push(layout);
    }
    for m in &mut members {
        m.ledger
            .select_proposal_policy(agreed_envelope().id())
            .unwrap();
    }
    let script_pubkey = if musig {
        let policy = roundtable_core::spend_verification::script::musig2::RangedMusig2::new(
            bitcoin::Network::Regtest,
            members.iter().map(|m| m.account.cosigner()).collect(),
        )
        .unwrap();
        let script = policy.script_pubkey(Keychain::External, 0).unwrap();
        for member in &mut members {
            member.operating_policy = Some(OperatingPolicy::KeyPath(KeyPathPolicy::Musig2(
                policy.clone(),
            )));
        }
        script
    } else {
        policy
            .as_ref()
            .unwrap()
            .script_pubkey(Keychain::External, 0)
            .unwrap()
    };
    let coin = ResolvedInput {
        outpoint: OutPoint {
            txid: Txid::from_byte_array([7; 32]),
            vout: 0,
        },
        txout: TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey,
        },
        keychain: Keychain::External,
        derivation_index: 0,
    };
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(98_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([8; 20])),
        }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(coin.txout.clone());
    (members, layouts, Wallet(coin), psbt)
}

fn agreed_envelope() -> crate::table::negotiation::Configuration {
    use crate::table::negotiation::{Choice, Configuration, Limits};
    Configuration {
        setup: [9; 32],
        choice: Choice::FrostTally,
        members: vec![],
        limits: Limits {
            inputs: 32,
            outputs: 32,
            psbt_bytes: 16384,
            ..Limits::CEILINGS
        },
        recipients: vec![0, 1, 2, 3, 4],
        behaviors: vec![0],
    }
}

fn paying(psbt: &Psbt, recipient: ScriptBuf) -> Psbt {
    let mut tx = psbt.unsigned_tx.clone();
    tx.output[0].script_pubkey = recipient;
    let mut next = Psbt::from_unsigned_tx(tx).unwrap();
    next.inputs[0].witness_utxo = psbt.inputs[0].witness_utxo.clone();
    next
}

fn nulldata() -> ScriptBuf {
    ScriptBuf::new_op_return(
        bitcoin::script::PushBytesBuf::try_from(b"roundtable".to_vec()).unwrap(),
    )
}

/// Complete using two real fixed-session approvals; the observer stays offline.
fn complete_fixed(members: &mut [Member], wallet: &impl WalletView, psbt: &Psbt) -> Psbt {
    members[2].fixed_publish_window(0, NOW).unwrap();
    let offers = members[2]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(wallet, &psbt.serialize(), "envelope", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(wallet, &Chain, &review, NOW)
        .unwrap();
    let events = payment_events(&members[0], txid);
    absorb_events(&mut members[2], wallet, &events);
    members[2]
        .fixed_test_finish_public_inbox(wallet, NOW)
        .unwrap();
    let review = members[2].review_motion(wallet, &txid).unwrap();
    members[2]
        .commit_approval(wallet, &Chain, &review, NOW)
        .unwrap();
    let events = payment_events(&members[2], txid);
    absorb_events(&mut members[0], wallet, &events);
    let complete = members[0].ledger.motion(&txid).unwrap().unwrap().psbt;
    let complete = Psbt::deserialize(&complete).unwrap();
    assert!(complete.inputs.iter().all(|i| i.tap_key_sig.is_some()));
    assert!(members[1].ledger.motion(&txid).unwrap().is_none());
    complete
}
fn payment_events(
    member: &Member,
    txid: Txid,
) -> Vec<(bitcoin::secp256k1::XOnlyPublicKey, Vec<u8>)> {
    member
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (member.publisher.public(), r.event_json))
        .collect()
}

fn absorb_minted(
    receiver: &mut Member,
    wallet: &impl WalletView,
    publisher: bitcoin::secp256k1::XOnlyPublicKey,
    event: &[u8],
) -> crate::table::pump::Turn {
    absorb_events(receiver, wallet, &[(publisher, event.to_vec())])
}

fn absorb_events(
    receiver: &mut Member,
    wallet: &impl WalletView,
    events: &[(bitcoin::secp256k1::XOnlyPublicKey, Vec<u8>)],
) -> crate::table::pump::Turn {
    absorb_at(receiver, wallet, events, NOW, None)
}

fn absorb_at<W: WalletView>(
    receiver: &mut Member,
    wallet: &W,
    events: &[(bitcoin::secp256k1::XOnlyPublicKey, Vec<u8>)],
    now: u64,
    proposed_cursor: Option<u64>,
) -> crate::table::pump::Turn {
    use crate::{
        addressing::TableStream,
        socket::{
            courier::Progress,
            event::{admit, Window},
        },
        table::pump::{absorb, Absorbing},
    };
    let admitted = events
        .iter()
        .map(|(publisher, event)| {
            admit(
                event,
                &TableStream::participants(*publisher, vec![*publisher]).unwrap(),
                Window {
                    table_created: receiver.identity.table_created,
                    backdate_margin: 7_200,
                    now,
                },
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let roster: Vec<_> = receiver
        .joins
        .iter()
        .map(|(slot, (author, _))| (*slot, *author))
        .collect();
    let mut configuration = agreed_envelope();
    if receiver.musig2_policy().is_some() {
        configuration.choice = crate::table::negotiation::Choice::Musig2Tally;
    }
    configuration.behaviors = vec![0];
    absorb(
        &mut receiver.ledger,
        &Absorbing {
            negotiated: Some(&configuration),
            relay_list_hash: None,
            relay_count: 0,
            stream: &receiver.stream,
            wallet_id: &receiver.identity.wallet_id,
            plane: Plane::Table,
            policy: receiver.operating_policy.as_ref(),

            wallet,
            roster: &roster,
            p2mr: None,
            context: Some(&receiver.context),
            my_slot: Some(receiver.identity.my_slot),
            own_account: None,
        },
        Progress {
            observed_at: now,
            admitted,
            proposed_cursor,
            ..Progress::default()
        },
    )
    .unwrap()
}

fn restart(member: &mut Member, layout: &StoreLayout, label: &str) {
    // Unique per call: parallel tests reuse labels, and a shared spare store
    // fails with AlreadyLeased.
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let spare_dir = std::env::temp_dir().join(format!(
        "frost-restart-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&spare_dir).unwrap();
    let spare = Ledger::open(&StoreLayout::beside(&spare_dir, "member"), &mut OsEntropy).unwrap();
    drop(std::mem::replace(&mut member.ledger, spare));
    member.ledger = Ledger::open(layout, &mut OsEntropy).unwrap();
    // A real Member open has no previous manifest or verified-approval cache.
    member.fixed_manifest_cache = Default::default();
    member.fixed_inbox_check = None;
    if let Some(state) = &mut member.tally {
        state.aggregation = None;
    }
    member.fixed_offer_after = 19;
    member.fixed_inbox_after = 19;
    member.fixed_work_after = None;
    member.fixed_session_turn.clear();
    member.fixed_public_after = None;
}

fn with_change(members: &[Member], psbt: &Psbt) -> Psbt {
    let policy = members[0].frost_policy().unwrap();
    let mut tx = psbt.unsigned_tx.clone();
    tx.output = vec![
        TxOut {
            value: Amount::from_sat(25_000),
            script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([8; 20])),
        },
        TxOut {
            value: Amount::from_sat(73_000),
            script_pubkey: policy.script_pubkey(Keychain::Internal, 0).unwrap(),
        },
    ];
    let mut out = Psbt::from_unsigned_tx(tx).unwrap();
    out.inputs[0].witness_utxo = psbt.inputs[0].witness_utxo.clone();
    let key = policy.internal_key(Keychain::Internal, 0).unwrap();
    out.outputs[1].tap_internal_key = Some(key);
    out.outputs[1].tap_key_origins.insert(
        key,
        (
            vec![],
            (
                bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]),
                DerivationPath::from_str("m/86'/1'/0'/1/0").unwrap(),
            ),
        ),
    );
    out
}

fn resend(
    members: &mut [Member],
    from: usize,
    txid: Txid,
    copy: &Psbt,
) -> crate::table::pump::Turn {
    resend_to(members, from, 1, txid, copy)
}

fn resend_to(
    members: &mut [Member],
    from: usize,
    to: usize,
    txid: Txid,
    copy: &Psbt,
) -> crate::table::pump::Turn {
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    let mut copy = copy.clone();
    let signed = Psbt::deserialize(&stored.psbt).unwrap();
    for (input, original) in copy.inputs.iter_mut().zip(&signed.inputs) {
        input.tap_key_sig = original.tap_key_sig;
    }
    let payload = members[0]
        .proposal_payload(&stored.header, &copy.serialize())
        .unwrap();
    let sender = &mut members[from];
    let minted = crate::envelope::build::build_wrap(
        &sender.stream,
        &sender.publisher,
        &sender.seal,
        &payload,
        &sender.identity.wallet_id,
        NOW,
        &mut sender.runtime,
    )
    .unwrap();
    let publisher = sender.publisher.public();
    let wallet = Wallet(ResolvedInput {
        outpoint: copy.unsigned_tx.input[0].previous_output,
        txout: copy.inputs[0].witness_utxo.clone().unwrap(),
        keychain: Keychain::External,
        derivation_index: 0,
    });
    absorb_minted(&mut members[to], &wallet, publisher, &minted.event)
}

fn change_is_owned(review: &ReviewedPayment) -> bool {
    review.payment().outputs()[1].ownership().is_owned()
}

struct CrashWallet(Vec<ResolvedInput>);
impl WalletView for CrashWallet {
    fn resolve(&self, point: &OutPoint) -> Option<ResolvedInput> {
        self.0.iter().find(|coin| coin.outpoint == *point).cloned()
    }
}

fn crash_wallet(policy: &RangedFrost, wallet: Wallet, psbt: Psbt) -> (CrashWallet, Psbt) {
    let mut second = wallet.0.clone();
    second.outpoint.vout = 1;
    second.derivation_index = 1;
    second.txout.script_pubkey = policy.script_pubkey(Keychain::External, 1).unwrap();
    let mut transaction = psbt.unsigned_tx;
    let mut input = transaction.input[0].clone();
    input.previous_output = second.outpoint;
    transaction.input.push(input);
    transaction.output[0].value = Amount::from_sat(198_000);
    let mut psbt = Psbt::from_unsigned_tx(transaction).unwrap();
    psbt.inputs[0].witness_utxo = Some(wallet.0.txout.clone());
    psbt.inputs[1].witness_utxo = Some(second.txout.clone());
    (CrashWallet(vec![wallet.0, second]), psbt)
}

#[test]
fn unsigned_frost_psbt_cannot_start_a_payment() {
    let (mut members, _, wallet, psbt) = setup();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "unsigned", NOW)
        .unwrap();
    let txid = review.txid();
    let turn = resend(&mut members, 0, txid, &psbt);
    assert_eq!(turn.refused.wrong_plane, 1);
    assert!(turn.motions.is_empty());
    assert!(members[1].ledger.motion(&txid).unwrap().is_none());
    assert!(members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
}

/// A 32-input, 32-output payment: the largest the table allows. Signing it
/// takes one nonce pair per input from each approver's window, so one such
/// payment uses up a whole 32-pair window.
fn largest_payment(members: &[Member], psbt: &Psbt) -> (Psbt, CrashWallet) {
    let script = |keychain, index| match (members[0].frost_policy(), members[0].musig2_policy()) {
        (Some(policy), None) => policy.script_pubkey(keychain, index).unwrap(),
        (None, Some(policy)) => policy.script_pubkey(keychain, index).unwrap(),
        _ => panic!("one formed signing policy"),
    };
    let internal_key = |keychain, index| match (members[0].frost_policy(), members[0].musig2_policy()) {
        (Some(policy), None) => policy.internal_key(keychain, index).unwrap(),
        (None, Some(policy)) => policy.internal_key(keychain, index).unwrap(),
        _ => panic!("one formed signing policy"),
    };
    let coins = (0..32u32)
        .map(|index| ResolvedInput {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: index,
            },
            txout: TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: script(Keychain::External, index),
            },
            keychain: Keychain::External,
            derivation_index: index,
        })
        .collect::<Vec<_>>();
    let mut tx = psbt.unsigned_tx.clone();
    tx.input = coins
        .iter()
        .map(|coin| TxIn {
            previous_output: coin.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        })
        .collect();
    tx.output = (0..32u32)
        .map(|index| TxOut {
            value: Amount::from_sat(99_000),
            script_pubkey: script(Keychain::Internal, index),
        })
        .collect();
    let mut largest = Psbt::from_unsigned_tx(tx).unwrap();
    for (input, coin) in largest.inputs.iter_mut().zip(&coins) {
        input.witness_utxo = Some(coin.txout.clone());
    }
    for (index, output) in largest.outputs.iter_mut().enumerate() {
        let key = internal_key(Keychain::Internal, index as u32);
        output.tap_internal_key = Some(key);
        output.tap_key_origins.insert(
            key,
            (
                vec![],
                (
                    bitcoin::bip32::Fingerprint::from([1, 2, 3, 4]),
                    DerivationPath::from_str(&format!("m/86'/1'/0'/1/{index}")).unwrap(),
                ),
            ),
        );
    }
    (largest, CrashWallet(coins))
}

/// FR15. A used-up window holds no place. Seat 2 supplied eight windows and
/// proposer 0 keeps the newest four, generations 5 to 8. One payment then uses
/// up generation 5. Generation 4, still usable on seat 2, arrives again (a
/// forwarded or re-announced copy). It must be kept in place of the used-up
/// window, not refused because four windows rank above it.
#[test]
fn fr15_a_used_up_window_holds_no_place_for_an_owners_live_window() {
    let (mut members, _, _, psbt) = setup();
    let (largest, wallet) = largest_payment(&members, &psbt);
    let owner = members[2].publisher.public();
    let mut windows = Vec::new();
    for at in 0..8 {
        let window = members[2].fixed_publish_window(0, NOW).unwrap();
        let event = members[2]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .find(|r| members[2].ledger.fixed_offer_window(&r.event_id).unwrap() == Some(window))
            .unwrap()
            .event_json;
        absorb_at(&mut members[0], &wallet, &[(owner, event)], NOW + at, None);
        while members[0].fixed_promote_ready_offers(19).unwrap().is_some() {}
        windows.push(window);
    }
    let kept = |m: &Member| {
        m.ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .filter(|(seat, _, _)| *seat == 2)
            .map(|(_, o, _)| o.descriptor.id())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        kept(&members[0]),
        windows[4..].iter().copied().collect(),
        "fixture: generations 5 to 8 are kept"
    );
    // One 32-input payment uses up the window kept longest: generation 5.
    let review = members[0]
        .review_payment_at(&wallet, &largest.serialize(), "use one window", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let events = payment_events(&members[0], txid);
    absorb_events(&mut members[2], &wallet, &events);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    assert_eq!(
        kept(&members[0]),
        windows[5..].iter().copied().collect(),
        "fixture: generation 5 is used up"
    );
    // Generation 4 arrives again.
    let seal = members[2]
        .ledger
        .fixed_own_offer(windows[3])
        .unwrap()
        .unwrap()
        .1;
    let forwarder = &mut members[1];
    let minted = crate::envelope::build::wrap_retained_seal(
        &forwarder.stream,
        &forwarder.publisher,
        &forwarder.identity.wallet_id,
        &seal,
        NOW + 20,
        &mut forwarder.runtime,
    )
    .unwrap();
    let publisher = forwarder.publisher.public();
    let turn = absorb_at(
        &mut members[0],
        &wallet,
        &[(publisher, minted.event)],
        NOW + 20,
        None,
    );
    assert_eq!(
        turn.refused.stale_offer, 0,
        "a used-up window took a place from a usable one"
    );
    while members[0].fixed_promote_ready_offers(19).unwrap().is_some() {}
    let mut want = windows[5..]
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    want.insert(windows[3]);
    assert_eq!(kept(&members[0]), want);
}

/// FR15. A window this proposer has allocated in full is dropped from its
/// kept offers at the next promotion, and a copy of it forwarded later is
/// refused on arrival, before it can take a place or cost its owner.
#[test]
fn fr15_a_window_this_proposer_used_up_is_dropped_and_refused() {
    let (mut members, _, _, psbt) = setup();
    let (largest, wallet) = largest_payment(&members, &psbt);
    complete_fixed(&mut members, &wallet, &largest);
    let spent = members[2]
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .find(|w| w.descriptor.scope.proposer == 0)
        .unwrap()
        .descriptor
        .id();
    let seal = members[2].ledger.fixed_own_offer(spent).unwrap().unwrap().1;
    let kept = |m: &Member| -> Vec<Vec<u8>> {
        let mut q = m.ledger.connection().prepare(
            "SELECT substr(object,1,16) FROM fixed_inbox_slots WHERE author=2 AND kind=3 ORDER BY rowid").unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert_eq!(
        kept(&members[0]),
        vec![spent.to_vec()],
        "fixture: one kept window, now fully allocated"
    );
    assert!(members[0]
        .ledger
        .fixed_held_offers()
        .unwrap()
        .iter()
        .all(|(seat, _, _)| *seat != 2));
    // Seat 2's next window is promoted; the used-up one goes first.
    let next = members[2].fixed_publish_window(0, NOW).unwrap();
    let event = members[2]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .find(|r| members[2].ledger.fixed_offer_window(&r.event_id).unwrap() == Some(next))
        .unwrap()
        .event_json;
    let owner = members[2].publisher.public();
    absorb_at(&mut members[0], &wallet, &[(owner, event)], NOW + 1, None);
    while members[0].fixed_promote_ready_offers(19).unwrap().is_some() {}
    assert_eq!(
        kept(&members[0]),
        vec![next.to_vec()],
        "the used-up window left the kept offers"
    );
    // A forwarded copy of the used-up window is refused before it is stored.
    let forwarder = &mut members[1];
    let minted = crate::envelope::build::wrap_retained_seal(
        &forwarder.stream,
        &forwarder.publisher,
        &forwarder.identity.wallet_id,
        &seal,
        NOW + 2,
        &mut forwarder.runtime,
    )
    .unwrap();
    let publisher = forwarder.publisher.public();
    let turn = absorb_at(
        &mut members[0],
        &wallet,
        &[(publisher, minted.event)],
        NOW + 2,
        None,
    );
    assert_eq!(
        turn.refused.stale_offer, 1,
        "a used-up window is refused on arrival"
    );
    assert_eq!(kept(&members[0]), vec![next.to_vec()]);
}

#[test]
fn agreed_envelope_governs_frost_recipient_types() {
    use crate::table::negotiation::{check_operating_key_path, Error};
    let (members, _, wallet, psbt) = setup();
    let configuration = agreed_envelope();
    let hold = |psbt: &Psbt| {
        members[0]
            .frost_hold(&wallet, &psbt.serialize(), &psbt.unsigned_tx.compute_txid())
            .unwrap()
    };
    assert_eq!(
        check_operating_key_path(&configuration, &hold(&psbt)),
        Ok(())
    );
    let taproot = paying(
        &psbt,
        members[0]
            .frost_policy()
            .unwrap()
            .script_pubkey(Keychain::External, 1)
            .unwrap(),
    );
    assert_eq!(
        check_operating_key_path(&configuration, &hold(&taproot)),
        Ok(())
    );
    // The Bitcoin review alone calls this output foreign and lets it through.
    assert_eq!(
        check_operating_key_path(&configuration, &hold(&paying(&psbt, nulldata()))),
        Err(Error::Unsupported)
    );
    let narrowed = crate::table::negotiation::Configuration {
        recipients: vec![4],
        ..configuration
    };
    assert_eq!(
        check_operating_key_path(&narrowed, &hold(&psbt)),
        Err(Error::Unsupported)
    );
    assert_eq!(check_operating_key_path(&narrowed, &hold(&taproot)), Ok(()));
}

#[test]
fn an_unknown_frost_input_waits_without_stranding_the_next_fixed_payment() {
    let (mut members, _, wallet, psbt) = setup();
    let policy = members[0].frost_policy().unwrap().clone();
    let (both, _) = crash_wallet(&policy, wallet, psbt.clone());
    let second = both.0[1].clone();
    let mut other = psbt.clone();
    other.unsigned_tx.input[0].previous_output = second.outpoint;
    other.inputs[0].witness_utxo = Some(second.txout.clone());
    let stuck = psbt.unsigned_tx.compute_txid();
    let next = other.unsigned_tx.compute_txid();
    members[2].fixed_publish_window(0, NOW).unwrap();
    let offers = members[2]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &both, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let mut events = Vec::new();
    for payment in [&psbt, &other] {
        let review = members[0]
            .review_payment_at(&both, &payment.serialize(), "dependency", NOW)
            .unwrap();
        members[0]
            .commit_approval(&both, &Chain, &review, NOW)
            .unwrap();
        events.extend(payment_events(&members[0], review.txid()));
    }
    let only_second = CrashWallet(vec![second]);
    absorb_events(&mut members[1], &only_second, &events);
    for _ in 0..4 {
        members[1]
            .fixed_test_finish_public_inbox(&only_second, NOW)
            .unwrap();
    }
    assert!(members[1].ledger.motion(&next).unwrap().is_some());
    assert!(members[1].ledger.motion(&stuck).unwrap().is_none());
    // The authenticated manifest waits locally; no relay replay is needed.
    for _ in 0..4 {
        members[1]
            .fixed_test_finish_public_inbox(&both, NOW)
            .unwrap();
    }
    assert!(members[1].ledger.motion(&stuck).unwrap().is_some());
    assert!(!members[1].ledger.has_signing_intent(&stuck));
    assert!(!members[1].ledger.has_signing_intent(&next));
}




#[test]
fn a_frost_payment_without_member_attestation_is_never_created() {
    // FR8: the pump took in a proposal with no verified origin on a FROST
    // table, and its set-up then failed on every device. A payment is now
    // created only from its proposer's stamp, and the refusal is final.
    let (mut members, _, wallet, psbt) = setup();
    let txid = psbt.unsigned_tx.compute_txid();
    let payload = Payload::PsbtWithTerms {
        wallet_id: members[0].identity.wallet_id,
        unsigned_txid: txid,
        proposer_slot: 0,
        memo: "no stamp".into(),
        replaces: None,
        psbt: psbt.serialize(),
        origin_stamp: vec![0x55; 166],
    };
    let sender = &mut members[0];
    let minted = crate::envelope::build::build_wrap(
        &sender.stream,
        &sender.publisher,
        &sender.seal,
        &payload,
        &sender.identity.wallet_id,
        NOW,
        &mut sender.runtime,
    )
    .unwrap();
    let publisher = sender.publisher.public();
    let turn = absorb_at(
        &mut members[1],
        &wallet,
        &[(publisher, minted.event)],
        NOW,
        Some(NOW),
    );
    assert_eq!(turn.refused.unstamped, 1);
    assert!(members[1].ledger.motion(&txid).unwrap().is_none());
    assert_eq!(turn.committed_cursor, Some(NOW));
    members[1].progress_signing_pending(&wallet, NOW).unwrap();
}

#[test]
fn completed_frost_can_submit_against_mempool_but_new_signing_and_confirmed_conflicts_stay_guarded()
{
    use crate::motion::nonce_window::Scheme::Frost;
    use crate::table::seams::{
        input_facts_allow_signed_submission, InputChainObservation, InputChainState,
    };
    struct ConflictChain {
        depth: Option<u32>,
        fresh: bool,
        complete_inputs: bool,
        calls: std::cell::Cell<u32>,
    }
    impl ChainView for ConflictChain {
        fn observe(&self, _: &Txid) -> ChainSnapshot {
            ChainSnapshot {
                tip_height: 100,
                confirmations: 0,
                spender: Some(Txid::from_byte_array([0xee; 32])),
                spender_confirmations: self.depth,
                is_fresh: self.fresh,
            }
        }
        fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
            false
        }
        fn input_observations(&self, _: &Txid, inputs: &[OutPoint]) -> Vec<InputChainObservation> {
            if !self.complete_inputs {
                return vec![];
            }
            inputs
                .iter()
                .map(|outpoint| InputChainObservation {
                    outpoint: *outpoint,
                    state: match self.depth {
                        None => InputChainState::Unknown,
                        Some(depth) => InputChainState::Spent {
                            txid: Txid::from_byte_array([0xee; 32]),
                            confirmations: depth,
                            block: (depth > 0)
                                .then(|| bitcoin::BlockHash::from_byte_array([0xdd; 32])),
                        },
                    },
                })
                .collect()
        }
        fn inputs_submittable(&self, txid: &Txid, inputs: &[OutPoint]) -> bool {
            self.fresh
                && input_facts_allow_signed_submission(
                    txid,
                    inputs,
                    &self.input_observations(txid, inputs),
                )
        }
        fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
            self.calls.set(self.calls.get() + 1);
            BroadcastOutcome::Accepted
        }
    }
    let (mut members, _, wallet, psbt) = setup();
    members[1].fixed_publish_window(0, NOW).unwrap();
    let offers = members[1]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "dispatch", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let events = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[1], &wallet, &events);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    assert!(members[1]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let member = &mut members[1];
    let now = member.runtime.now_unix().max(NOW);
    for (depth, fresh, complete_inputs) in [
        (None, true, true),
        (Some(0), false, true),
        (Some(0), true, false),
    ] {
        let chain = ConflictChain {
            depth,
            fresh,
            complete_inputs,
            calls: std::cell::Cell::new(0),
        };
        assert!(member
            .prepare_threshold_dispatch(&wallet, &chain, Frost, &txid, now + 10)
            .unwrap()
            .is_none());
        assert_eq!(chain.calls.get(), 0);
    }
    let mempool = ConflictChain {
        depth: Some(0),
        fresh: true,
        complete_inputs: true,
        calls: std::cell::Cell::new(0),
    };
    let review = member.review_motion(&wallet, &txid).unwrap();
    assert!(matches!(
        member.ensure_proposal_review_authority(
            &wallet,
            &mempool,
            &review,
            review.overlap_fingerprint()
        ),
        Err(SpendError::InputsUnavailable)
    ));
    assert!(!member.ledger.musig2_chain_fresh(&txid));
    let candidate = member
        .prepare_threshold_dispatch(&wallet, &mempool, Frost, &txid, now + 10)
        .unwrap()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    assert!(member
        .begin_threshold_dispatch(&wallet, &mempool, candidate, now + 10)
        .unwrap()
        .is_none());
    assert!(member
        .ledger
        .motion(&txid)
        .unwrap()
        .unwrap()
        .broadcast_attempted_at
        .is_none());
    let candidate = member
        .prepare_threshold_dispatch(&wallet, &mempool, Frost, &txid, now + 10)
        .unwrap()
        .unwrap();
    let uncertain = ConflictChain {
        depth: None,
        fresh: true,
        complete_inputs: true,
        calls: std::cell::Cell::new(0),
    };
    assert!(member
        .begin_threshold_dispatch(&wallet, &uncertain, candidate, now + 10)
        .unwrap()
        .is_none());
    assert!(
        member
            .ledger
            .motion(&txid)
            .unwrap()
            .unwrap()
            .broadcast_attempted_at
            .is_none(),
        "a prepared candidate cannot arm a send after its input evidence becomes unknown"
    );
    let candidate = member
        .prepare_threshold_dispatch(&wallet, &mempool, Frost, &txid, now + 10)
        .unwrap()
        .unwrap();
    let handoff = member
        .begin_threshold_dispatch(&wallet, &mempool, candidate, now + 10)
        .unwrap()
        .unwrap();
    assert_eq!(mempool.calls.get(), 0);
    assert_eq!(
        handoff.send(&mempool),
        crate::motion::broadcast::Sent::Accepted
    );
    assert_eq!(mempool.calls.get(), 1);

    let confirmed = ConflictChain {
        depth: Some(1),
        fresh: true,
        complete_inputs: true,
        calls: std::cell::Cell::new(0),
    };
    assert!(member
        .prepare_threshold_dispatch(&wallet, &confirmed, Frost, &txid, now + 60)
        .unwrap()
        .is_none());
    assert!(
        member
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .dispatch_paused
    );
    // A reorg back to mempool cannot silently resume a confirmed-conflict pause.
    assert!(member
        .prepare_threshold_dispatch(&wallet, &mempool, Frost, &txid, now + 60)
        .unwrap()
        .is_none());
    assert_eq!(confirmed.calls.get(), 0);
    let review = member.review_motion(&wallet, &txid).unwrap();
    member
        .resume_motion(
            &wallet,
            &Chain,
            &review,
            review.overlap_fingerprint(),
            now + 60,
        )
        .unwrap();
    assert!(member
        .prepare_threshold_dispatch(&wallet, &mempool, Frost, &txid, now + 60)
        .unwrap()
        .is_some());
}

#[test]
fn a_fixed_nonce_supply_limit_for_one_proposer_leaves_room_for_another() {
    let (mut members, _, _, _) = setup();
    for _ in 0..8 {
        members[1].fixed_publish_window(0, NOW).unwrap();
    }
    let before = members[1].ledger.nonce_windows().unwrap();
    assert!(matches!(
        members[1].fixed_publish_window(0, NOW),
        Err(SpendError::Store(LedgerError::Capacity))
    ));
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), before);
    members[1].fixed_publish_window(2, NOW).unwrap();
    assert_eq!(
        members[1].ledger.nonce_windows().unwrap().windows.len(),
        before.windows.len() + 1
    );
}

#[test]
fn fixed_member_frost_three_of_five_finishes_with_two_members_offline() {
    for proposer in [0usize, 4] {
        let (mut members, layouts, wallet, psbt) = setup_threshold(3);
        // All four owners supplied nonces before leaving. The two absent
        // members do nothing after this step; they need not see the payment.
        for seat in 0..5 {
            if seat == proposer {
                continue;
            }
            members[seat]
                .fixed_publish_window(proposer as u8, NOW)
                .unwrap();
            let events = members[seat]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[seat].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[proposer], &wallet, &events);
            members[proposer].fixed_promote_ready_offers(19).unwrap();
        }
        let review = members[proposer]
            .review_payment_at(&wallet, &psbt.serialize(), "fixed FROST", NOW)
            .unwrap();
        let txid = review.txid();
        members[proposer]
            .fixed_commit_proposer(&wallet, &Chain, &review, None, NOW)
            .unwrap();
        let checked = members[proposer]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap();
        assert_eq!(checked.manifest().groups.len(), 6);
        let original = checked.manifest().encode().unwrap();
        let input_room = members[proposer].ledger.fixed_input_future().unwrap();
        assert!(input_room > 0);
        restart(
            &mut members[proposer],
            &layouts[proposer],
            &format!("fixed-proposer-{proposer}"),
        );
        assert_eq!(
            members[proposer].ledger.fixed_input_future().unwrap(),
            input_room
        );
        members[proposer]
            .fixed_commit_proposer(&wallet, &Chain, &review, None, NOW)
            .unwrap();
        assert_eq!(
            members[proposer]
                .fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            original
        );

        let others = if proposer == 0 {
            [1usize, 2]
        } else {
            [0usize, 2]
        };
        let proposal_events = members[proposer]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[proposer].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        let mut contributions = Vec::new();
        for seat in others {
            let m = &mut members[seat];
            absorb_events(m, &wallet, &proposal_events);
            m.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
            assert!(m.ledger.exact_authorization(&txid).unwrap().is_none());

            if !contributions.is_empty() {
                absorb_events(m, &wallet, &contributions);
                m.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
            }
            let review = m.review_motion(&wallet, &txid).unwrap();
            m.commit_approval(&wallet, &Chain, &review, NOW).unwrap();
            if seat == others[0] {
                let before = m.ledger.nonce_windows().unwrap();
                let authorization = m.ledger.exact_authorization(&txid).unwrap();
                restart(
                    m,
                    &layouts[seat],
                    &format!("fixed-approver-{proposer}-{seat}"),
                );
                // A retried command reuses the saved contribution and seal.
                // Receiving the manifest again is unnecessary after reopening.
                m.commit_approval(&wallet, &Chain, &review, NOW).unwrap();
                assert_eq!(m.ledger.nonce_windows().unwrap(), before);
                assert_eq!(m.ledger.exact_authorization(&txid).unwrap(), authorization);
            }
            let originals=m.ledger.retained_artifacts(&txid).unwrap().into_iter().filter(|a|{
                let opened=crate::envelope::open::open_seal(&m.stream,&m.identity.wallet_id,&a.seal_json).unwrap();
                opened.author==m.seal.public() && matches!(opened.payload,Payload::FixedSigning{ref body,..} if crate::motion::sign_protocol::Approval::decode(body).is_ok())
            }).collect::<Vec<_>>();
            for original in originals {
                let packet = crate::envelope::build::wrap_retained_seal(
                    &m.stream,
                    &m.publisher,
                    &m.identity.wallet_id,
                    &original.seal_json,
                    NOW,
                    &mut m.runtime,
                )
                .unwrap();
                contributions.push((m.publisher.public(), packet.event));
            }
        }
        assert!(members[others[1]]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        absorb_events(&mut members[proposer], &wallet, &contributions);
        members[proposer]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        assert!(members[proposer]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        let stored = members[proposer].ledger.motion(&txid).unwrap().unwrap();
        let held = members[proposer]
            .frost_hold(&wallet, &stored.psbt, &txid)
            .unwrap();
        assert!(held.complete());
        held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
            .unwrap();
        for seat in (0..5).filter(|s| *s != proposer && !others.contains(s)) {
            assert!(members[seat].ledger.motion(&txid).unwrap().is_none());
        }
    }
}

/// Six blocks deep: the payment's own transaction spent its inputs.
struct Deep;
impl ChainView for Deep {
    fn observe(&self, txid: &Txid) -> ChainSnapshot {
        ChainSnapshot {
            tip_height: 300,
            confirmations: 6,
            spender: Some(*txid),
            spender_confirmations: Some(6),
            is_fresh: true,
        }
    }
    fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
        true
    }
    fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
        BroadcastOutcome::Accepted
    }
}

/// The base payment moved onto its own coin, so every payment is distinct.
fn on_coin(wallet: &Wallet, psbt: &Psbt, index: u16) -> (Wallet, Psbt) {
    let mut coin = wallet.0.clone();
    let mut id = [0x6b; 32];
    id[..2].copy_from_slice(&index.to_be_bytes());
    coin.outpoint.txid = Txid::from_byte_array(id);
    let mut moved = psbt.clone();
    moved.unsigned_tx.input[0].previous_output = coin.outpoint;
    (Wallet(coin), moved)
}

/// Seat 0 proposes and seat 2 approves; both complete. Seat 1 is offline.
fn propose_and_complete(
    members: &mut [Member],
    wallet: &Wallet,
    psbt: &Psbt,
    index: u16,
) -> (Txid, Vec<OutPoint>) {
    let review = members[0]
        .review_payment_at(wallet, &psbt.serialize(), "lifetime", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(wallet, &Chain, &review, NOW)
        .unwrap_or_else(|e| panic!("payment {index}: the proposer could not approve: {e:?}"));
    let proposal = payment_events(&members[0], txid);
    let turn = absorb_events(&mut members[2], wallet, &proposal);
    assert_eq!(
        turn.refused,
        Default::default(),
        "payment {index}: seat 2 refused the proposer's payment"
    );
    members[2]
        .fixed_test_finish_public_inbox(wallet, NOW)
        .unwrap();
    let approval = members[2]
        .review_motion(wallet, &txid)
        .unwrap_or_else(|e| panic!("payment {index}: seat 2 holds no reviewable payment: {e:?}"));
    members[2]
        .commit_approval(wallet, &Chain, &approval, NOW)
        .unwrap();
    let approvals = payment_events(&members[2], txid);
    absorb_events(&mut members[0], wallet, &approvals);
    members[0]
        .fixed_test_finish_public_inbox(wallet, NOW)
        .unwrap();
    for seat in [0, 2] {
        assert!(
            members[seat]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            "payment {index} did not complete on seat {seat}"
        );
    }
    (txid, review.inputs.clone())
}

/// Journal and file charges are all returned, and the only peer SQL still
/// held is other members' current nonce offers (S17).
fn assert_settled_charges_returned(member: &Member, label: &str) {
    let usage = member.ledger.measured_resource_usage(3).unwrap().accounted;
    let mut offers = [0u64; 20];
    for (seat, held) in offers.iter_mut().enumerate() {
        *held = member.ledger.connection().query_row(
            "SELECT COALESCE(SUM(c.bytes),0) FROM peer_sql_charges c JOIN fixed_inbox_slots s ON s.slot=c.id
             WHERE s.kind=3 AND s.author=?1", [seat as i64], |r| r.get::<_, i64>(0)).unwrap() as u64;
    }
    assert_eq!(usage.journal.peer_by_seat, [0; 20], "{label}: journal");
    assert_eq!(usage.sql.peer_by_seat, offers, "{label}: SQL");
    assert_eq!(
        usage.blob_bytes.peer_by_seat, [0; 20],
        "{label}: blob bytes"
    );
    assert_eq!(
        usage.blob_files.peer_by_seat, [0; 20],
        "{label}: blob files"
    );
    let state = member.ledger.fixed_test_journal();
    assert!(
        state.admission.entries.is_empty()
            && state.fixed_acts.payments.payments.is_empty()
            && state.signing_delivery.episodes.is_empty(),
        "{label}: payment state remains"
    );
}

/// S7 within S17: a completion that seat 2 forwards to an observer is charged
/// to seat 2, the member who sent it, never to the proposer it names; the
/// charge returns when the payment settles on the observer.
#[test]
fn a_forwarded_completion_is_charged_to_its_forwarder_until_settled() {
    let (mut members, _, wallet, psbt) = setup();
    let complete = complete_fixed(&mut members, &wallet, &psbt);
    let txid = complete.unsigned_tx.compute_txid();
    resend_to(&mut members, 2, 1, txid, &complete);
    let observer = &mut members[1];
    let state = observer.ledger.fixed_test_journal();
    assert_eq!(state.admission.entries.len(), 1);
    assert!(
        state
            .admission
            .entries
            .values()
            .all(|e| e.prepared.owner == 2),
        "charged to the forwarder"
    );
    let usage = observer
        .ledger
        .measured_resource_usage(3)
        .unwrap()
        .accounted;
    assert!(usage.journal.peer_by_seat[2] > 0);
    assert_eq!(
        usage.journal.peer_by_seat[0], 0,
        "the proposer it names sent nothing here"
    );
    observer
        .observe_proposal_chain(
            &txid,
            &complete
                .unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect::<Vec<_>>(),
            &Deep,
        )
        .unwrap();
    observer.maintain_proposals(NOW).unwrap();
    assert_settled_charges_returned(observer, "observer");
    let history = observer
        .settled_payment(&txid)
        .unwrap()
        .expect("settled on the observer");
    assert!(
        !history.approved_here,
        "public signatures do not invent the observer's approval"
    );
}

/// S17 (lifetime, real limits): one proposer's FROST 2-of-3 payments, more
/// than the old lifetime allowance, are admitted, signed and settled; every
/// tenth completion is forwarded to the offline member by seat 2; per-member
/// storage stays flat on all three devices. Run in release through the
/// qualification runner.
#[test]
#[ignore = "lifetime run: release build through the qualification runner"]
fn one_hundred_thirty_settled_frost_payments_keep_per_member_storage_flat() {
    let (mut members, _, base_wallet, base) = setup();
    for index in 0..132u16 {
        if index % 30 == 0 {
            members[2].fixed_publish_window(0, NOW).unwrap();
            let offers = members[2]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[2].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[0], &base_wallet, &offers);
            members[0].fixed_promote_ready_offers(19).unwrap();
        }
        let (wallet, psbt) = on_coin(&base_wallet, &base, index);
        let (txid, inputs) = propose_and_complete(&mut members, &wallet, &psbt, index);
        let forwarded = index % 10 == 0;
        if forwarded {
            let complete =
                Psbt::deserialize(&members[0].ledger.motion(&txid).unwrap().unwrap().psbt).unwrap();
            resend_to(&mut members, 2, 1, txid, &complete);
            assert!(
                members[1].ledger.motion(&txid).unwrap().is_some(),
                "payment {index}: the forward was refused"
            );
        }
        for seat in [0usize, 1, 2] {
            if seat == 1 && !forwarded {
                continue;
            }
            members[seat]
                .observe_proposal_chain(&txid, &inputs, &Deep)
                .unwrap();
            members[seat].maintain_proposals(NOW).unwrap();
            assert!(
                members[seat].settled_payment(&txid).unwrap().is_some(),
                "payment {index} did not settle on seat {seat}"
            );
        }
        for (seat, member) in members.iter().enumerate() {
            assert_settled_charges_returned(member, &format!("payment {index}, seat {seat}"));
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[test]
fn settlement_crash_child() {
    let Ok(home) = std::env::var("MDK_SETTLE_HOME") else {
        return;
    };
    let (mut members, _, _, _) = setup();
    let root = std::path::Path::new(&home);
    restart(
        &mut members[0],
        &StoreLayout::beside(root, "member"),
        "settle-crash-child",
    );
    let target = std::fs::read_to_string(root.join("settle-target")).unwrap();
    let mut parts = target.split_whitespace();
    let txid: Txid = parts.next().unwrap().parse().unwrap();
    let input: OutPoint = parts.next().unwrap().parse().unwrap();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("MDK_SETTLE_CUT").unwrap(),
    );
    members[0]
        .observe_proposal_chain(&txid, &[input], &Deep)
        .unwrap();
    members[0].maintain_proposals(NOW).unwrap();
    panic!("settlement cut was not reached");
}

/// S17: the process dies after each settlement step (the record, the files,
/// the rows, the cleanup receipt). Every reopen converges on the same state:
/// settled, nothing charged, no rows or files left, nonce state untouched,
/// and late messages refused; a checkpoint keeps it that way.
#[cfg(any(test, feature = "test-support"))]
#[test]
fn settlement_process_death_at_every_cut_converges_on_open() {
    use crate::table::cut::Cut;
    let baseline = setup().0[0]
        .ledger
        .measured_resource_usage(3)
        .unwrap()
        .measured_blob_files;
    for cut in [
        Cut::SettlementRecorded,
        Cut::SettlementFilesRemoved,
        Cut::SettlementSqlDeleted,
        Cut::SettlementCleaned,
    ] {
        let (mut members, layouts, wallet, psbt) = setup();
        let complete = complete_fixed(&mut members, &wallet, &psbt);
        let txid = complete.unsigned_tx.compute_txid();
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
        let late = own_approval_events(&mut members[2], &txid);
        let windows = members[0].ledger.nonce_windows().unwrap();
        let kept = |m: &Member| {
            let state = m.ledger.fixed_test_journal();
            (
                state.fixed_acts.bindings.clone(),
                state.fixed_acts.consumed_txids.clone(),
                state.fixed_acts.proposers.bindings.clone(),
            )
        };
        let before = kept(&members[0]);
        let root = layouts[0].database.parent().unwrap();
        std::fs::write(
            root.join("settle-target"),
            format!("{txid} {}", complete.unsigned_tx.input[0].previous_output),
        )
        .unwrap();
        let spare = root.join("spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[0].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "table::member::frost_session::tests::settlement_crash_child",
                "--nocapture",
            ])
            .env("MDK_SETTLE_HOME", root)
            .env("MDK_SETTLE_CUT", cut.name())
            .output()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        for pass in ["reopen", "checkpoint"] {
            restart(
                &mut members[0],
                &layouts[0],
                &format!("settle-{}-{pass}", cut.name()),
            );
            let label = format!("{} after {pass}", cut.name());
            assert!(
                members[0].settled_payment(&txid).unwrap().is_some(),
                "{label}"
            );
            assert!(
                members[0]
                    .ledger
                    .fixed_test_journal()
                    .settlement
                    .pending_cleanup
                    .is_empty(),
                "{label}: open finishes cleanup"
            );
            assert_settled_charges_returned(&members[0], &label);
            assert!(
                members[0]
                    .ledger
                    .proposal_lifecycle(&txid)
                    .unwrap()
                    .is_none(),
                "{label}: replay resurrected the payment"
            );
            assert!(
                members[0].ledger.motion(&txid).unwrap().is_none(),
                "{label}"
            );
            assert_eq!(
                members[0]
                    .ledger
                    .measured_resource_usage(3)
                    .unwrap()
                    .measured_blob_files,
                baseline,
                "{label}: files remain"
            );
            assert_eq!(
                members[0].ledger.nonce_windows().unwrap(),
                windows,
                "{label}: nonce state changed"
            );
            assert_eq!(
                kept(&members[0]),
                before,
                "{label}: permanent bindings changed"
            );
            members[0].maintain_proposals(NOW).unwrap();
            members[0].maintain_proposals(NOW).unwrap();
            if pass == "reopen" {
                let turn = absorb_events(&mut members[0], &wallet, &late);
                assert_eq!(
                    turn.refused.settled,
                    late.len(),
                    "{label}: a late approval was not refused"
                );
                assert_settled_charges_returned(&members[0], &label);
                members[0].ledger.checkpoint_journal_for_test().unwrap();
            }
        }
    }
}

/// Every way to choose `size` seats from `seats`, in order.
fn groups_of(seats: &[usize], size: usize) -> Vec<Vec<usize>> {
    if size == 0 {
        return vec![vec![]];
    }
    let mut groups = Vec::new();
    for (i, first) in seats.iter().enumerate() {
        for mut rest in groups_of(&seats[i + 1..], size - 1) {
            rest.insert(0, *first);
            groups.push(rest);
        }
    }
    groups
}

/// The originals this member saved for its own approvals of `txid`, rewrapped
/// as the relay events another member would read.
fn own_approval_events(
    m: &mut Member,
    txid: &Txid,
) -> Vec<(bitcoin::secp256k1::XOnlyPublicKey, Vec<u8>)> {
    let originals = m
        .ledger
        .retained_artifacts(txid)
        .unwrap()
        .into_iter()
        .filter(|a| {
            let opened =
                crate::envelope::open::open_seal(&m.stream, &m.identity.wallet_id, &a.seal_json)
                    .unwrap();
            opened.author == m.seal.public()
                && matches!(opened.payload, Payload::FixedSigning { ref body, .. }
            if crate::motion::sign_protocol::Approval::decode(body).is_ok())
        })
        .collect::<Vec<_>>();
    originals
        .into_iter()
        .map(|original| {
            let packet = crate::envelope::build::wrap_retained_seal(
                &m.stream,
                &m.publisher,
                &m.identity.wallet_id,
                &original.seal_json,
                NOW,
                &mut m.runtime,
            )
            .unwrap();
            (m.publisher.public(), packet.event)
        })
        .collect()
}

/// Requirement 1 at member level: for every proposer, every approving group
/// that contains it finishes through each member's own `commit_approval`, and
/// the final transaction verifies. Members outside the group never see it.
#[test]
fn every_proposer_and_every_approving_group_finishes_at_member_level() {
    let mut finished = 0;
    for (threshold, count) in [(2u16, 3usize), (3, 5)] {
        for proposer in 0..count {
            let others = (0..count).filter(|s| *s != proposer).collect::<Vec<_>>();
            for approvers in groups_of(&others, usize::from(threshold) - 1) {
                let (mut members, _, wallet, psbt) = setup_quorum(threshold, count);
                for &seat in &others {
                    members[seat]
                        .fixed_publish_window(proposer as u8, NOW)
                        .unwrap();
                    let events = members[seat]
                        .ledger
                        .owed_nonce_windows()
                        .unwrap()
                        .into_iter()
                        .map(|r| (members[seat].publisher.public(), r.event_json))
                        .collect::<Vec<_>>();
                    absorb_events(&mut members[proposer], &wallet, &events);
                    members[proposer].fixed_promote_ready_offers(19).unwrap();
                }
                let label =
                    format!("{threshold}-of-{count} proposer {proposer} with {approvers:?}");
                let review = members[proposer]
                    .review_payment_at(&wallet, &psbt.serialize(), "every group", NOW)
                    .unwrap();
                let txid = review.txid();
                members[proposer]
                    .commit_approval(&wallet, &Chain, &review, NOW)
                    .unwrap();
                let proposal = payment_events(&members[proposer], txid);
                let mut contributions = Vec::new();
                for &seat in &approvers {
                    let m = &mut members[seat];
                    absorb_events(m, &wallet, &proposal);
                    m.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
                    if !contributions.is_empty() {
                        absorb_events(m, &wallet, &contributions);
                        m.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
                    }
                    let review = m.review_motion(&wallet, &txid).unwrap();
                    m.commit_approval(&wallet, &Chain, &review, NOW).unwrap();
                    contributions.extend(own_approval_events(m, &txid));
                }
                let last = *approvers.last().unwrap();
                assert!(
                    members[last]
                        .ledger
                        .fixed_payment(&txid)
                        .unwrap()
                        .unwrap()
                        .completion
                        .is_some(),
                    "{label}"
                );
                absorb_events(&mut members[proposer], &wallet, &contributions);
                members[proposer]
                    .fixed_test_finish_public_inbox(&wallet, NOW)
                    .unwrap();
                assert!(
                    members[proposer]
                        .ledger
                        .fixed_payment(&txid)
                        .unwrap()
                        .unwrap()
                        .completion
                        .is_some(),
                    "{label}"
                );
                let stored = members[proposer].ledger.motion(&txid).unwrap().unwrap();
                let held = members[proposer]
                    .frost_hold(&wallet, &stored.psbt, &txid)
                    .unwrap();
                assert!(held.complete(), "{label}");
                held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap(),
                )
                .unwrap();
                for seat in (0..count).filter(|s| *s != proposer && !approvers.contains(s)) {
                    assert!(
                        members[seat].ledger.motion(&txid).unwrap().is_none(),
                        "{label}"
                    );
                }
                finished += 1;
            }
        }
    }
    // 2-of-3: three proposers, two groups each. 3-of-5: five proposers, six groups each.
    assert_eq!(finished, 3 * 2 + 5 * 6);
}

#[test]
fn fixed_approved_work_resumes_after_reopen_and_a_locked_nonce_store() {
    use crate::motion::{nonce_selection, sign_protocol};
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    let marker = std::sync::Arc::new(crate::table::nonce_marker::MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for seat in 1..5 {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let events = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &events);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "resume approved", NOW)
        .unwrap();
    let txid = review.txid();
    let context = members[0]
        .fixed_context(&wallet, &psbt.serialize(), 0)
        .unwrap();
    let selection = nonce_selection::select(
        context.profile(),
        &members[0].ledger.fixed_held_offers().unwrap(),
    )
    .unwrap()
    .unwrap();
    let origin = members[0]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap();
    let plan = context
        .prepare_proposal(
            sign_protocol::Proposal {
                proposer: 0,
                psbt: psbt.serialize(),
                origin_stamp: origin.proof,
                memo: review.header.memo.clone(),
                replaces: None,
            },
            selection.offers,
            selection.groups,
        )
        .unwrap();
    let auth = ExactAuthorization {
        txid,
        outpoints: review.inputs.clone(),
        baseline_commitment: review.baseline_commitment,
        review_commitment: plan.review().unwrap(),
        terms_id: review.terms_id,
        incarnation: review.incarnation,
        recovered: false,
        state: LatchState::Signing,
    };
    // Stop exactly after consent+plan, before any Bitcoin signature. There is
    // no journal position with consent but without the reserved allocation.
    let pending =
        crate::table::fixed_proposing::authorize(&mut members[0].ledger, &plan, &auth).unwrap();
    assert!(pending.manifest.is_none());
    assert_eq!(
        members[0].ledger.exact_authorization(&txid).unwrap(),
        Some(auth.clone())
    );
    restart(&mut members[0], &layouts[0], "fixed-before-production");
    members[0]
        .ledger
        .connection()
        .execute("DELETE FROM fixed_inbox_slots WHERE kind=3", [])
        .unwrap();
    assert!(members[0].ledger.fixed_held_offers().unwrap().is_empty());
    members[0]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    let produced = members[0].ledger.fixed_proposer(pending.id).unwrap();
    assert_eq!(produced.allocations, pending.allocations);
    assert!(produced.manifest.is_some());
    let originals = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[1], &wallet, &originals);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review1 = members[1].review_motion(&wallet, &txid).unwrap();
    marker.set_unavailable(true);
    assert!(members[1]
        .commit_approval(&wallet, &Chain, &review1, NOW)
        .is_err());
    let checked = members[1]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked.plan(1, &groups).unwrap().id().unwrap();
    assert!(members[1].ledger.fixed_act(id).unwrap().result.is_none());
    let before = members[1].ledger.nonce_windows().unwrap();
    restart(&mut members[1], &layouts[1], "fixed-waiting-marker");
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), before);
    marker.set_unavailable(false);
    members[1]
        .observe_proposal_chain(&txid, &review1.inputs, &Chain)
        .unwrap();
    // These are driver retries, with no second human approval.
    members[1].fixed_progress_pending(&wallet, NOW).unwrap();
    assert!(members[1].ledger.fixed_act(id).unwrap().result.is_some());
    let after = members[1].ledger.nonce_windows().unwrap();
    members[1].fixed_progress_pending(&wallet, NOW).unwrap();
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), after);
    let shares = members[1]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[2], &wallet, &originals);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    absorb_events(&mut members[2], &wallet, &shares);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review2 = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review2, NOW)
        .unwrap();
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap();
    assert!(members[2]
        .frost_hold(&wallet, &stored.psbt, &txid)
        .unwrap()
        .complete());
}

#[test]
fn independent_fixed_proposers_survive_intake_order_and_public_completion() {
    for order in [[0usize, 1], [1usize, 0]] {
        let (mut members, layouts, wallet, psbt) = setup_threshold(3);
        for proposer in [0usize, 1] {
            for owner in 0..5 {
                if owner == proposer {
                    continue;
                }
                members[owner]
                    .fixed_publish_window(proposer as u8, NOW)
                    .unwrap();
                let events = members[owner]
                    .ledger
                    .owed_nonce_windows()
                    .unwrap()
                    .into_iter()
                    .map(|r| (members[owner].publisher.public(), r.event_json))
                    .collect::<Vec<_>>();
                absorb_events(&mut members[proposer], &wallet, &events);
                members[proposer].fixed_promote_ready_offers(19).unwrap();
            }
        }
        let txid = psbt.unsigned_tx.compute_txid();
        for proposer in [0usize, 1] {
            let review = members[proposer]
                .review_payment_at(&wallet, &psbt.serialize(), "independent", NOW)
                .unwrap();
            members[proposer]
                .fixed_commit_proposer(&wallet, &Chain, &review, None, NOW)
                .unwrap();
        }
        let roots = [0usize, 1].map(|proposer| {
            members[proposer]
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| (members[proposer].publisher.public(), r.event_json))
                .collect::<Vec<_>>()
        });
        for proposer in order {
            absorb_events(&mut members[2], &wallet, &roots[proposer]);
            members[2]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
        }
        assert_eq!(
            members[2].ledger.fixed_session_proposers(&txid).unwrap(),
            vec![0, 1]
        );
        let ids = members[2]
            .fixed_held_sessions(&wallet, &txid)
            .unwrap()
            .iter()
            .map(|s| s.id())
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        assert!(members[2]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        members[2].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[2], &layouts[2], "fixed-independent");
        assert_eq!(
            members[2]
                .fixed_held_sessions(&wallet, &txid)
                .unwrap()
                .iter()
                .map(|s| s.id())
                .collect::<Vec<_>>(),
            ids
        );
        let untouched = members[2].ledger.nonce_windows().unwrap();
        // Only the session from proposer 1 receives the other two shares.
        // The observer must aggregate that root even if proposer 0 arrived first.
        for signer in [0usize, 3] {
            absorb_events(&mut members[signer], &wallet, &roots[1]);
            members[signer]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
            if signer == 0 {
                let consent = members[signer].ledger.exact_authorization(&txid).unwrap();
                for _ in 0..2 {
                    members[signer]
                        .fixed_progress_pending(&wallet, NOW)
                        .unwrap();
                }
                assert_eq!(
                    members[signer].ledger.exact_authorization(&txid).unwrap(),
                    consent,
                    "a proposer can help another session without another human approval"
                );
            } else {
                let review = members[signer].review_motion(&wallet, &txid).unwrap();
                members[signer]
                    .commit_approval(&wallet, &Chain, &review, NOW)
                    .unwrap();
            }
            let messages = members[signer]
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| {
                    let json: serde_json::Value = serde_json::from_slice(&r.event_json).unwrap();
                    let opened = crate::envelope::open::open_wrap(
                        &members[signer].stream,
                        &members[signer].identity.wallet_id,
                        json["content"].as_str().unwrap(),
                    )
                    .unwrap();
                    matches!(opened.payload, Payload::FixedSigning { .. })
                })
                .map(|r| (members[signer].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[2], &wallet, &messages);
            members[2]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
        }
        let complete = members[2].ledger.motion(&txid).unwrap().unwrap();
        assert!(members[2]
            .frost_hold(&wallet, &complete.psbt, &txid)
            .unwrap()
            .complete());
        assert!(members[2]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        assert_eq!(members[2].ledger.nonce_windows().unwrap(), untouched);
        let public_review = members[2].review_motion(&wallet, &txid).unwrap();
        assert!(
            !members[2]
                .retained_approval_material(
                    &wallet,
                    &txid,
                    members[2].review_authority_id(&public_review)
                )
                .unwrap(),
            "other members' final signatures do not prove a local approval command completed"
        );
    }
}

#[test]
fn one_payment_approval_can_finish_a_later_independent_usable_session() {
    later_usable_session(false);
}

#[test]
fn an_approved_payment_accepts_a_later_fixed_session_when_optional_intake_is_full() {
    later_usable_session(true);
}

fn later_usable_session(pressure: bool) {
    use crate::table::{nonce_marker, nonce_windows};
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for proposer in [0usize, 1] {
        for owner in 0..5 {
            if owner == proposer {
                continue;
            }
            members[owner]
                .fixed_publish_window(proposer as u8, NOW)
                .unwrap();
            let events = members[owner]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[owner].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[proposer], &wallet, &events);
            members[proposer].fixed_promote_ready_offers(19).unwrap();
        }
        let review = members[proposer]
            .review_payment_at(&wallet, &psbt.serialize(), "same payment", NOW)
            .unwrap();
        members[proposer]
            .fixed_commit_proposer(&wallet, &Chain, &review, None, NOW)
            .unwrap();
    }
    let txid = psbt.unsigned_tx.compute_txid();
    let roots = [0usize, 1].map(|p| {
        members[p]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[p].publisher.public(), r.event_json))
            .collect::<Vec<_>>()
    });
    let old = members[2]
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .values()
        .find(|w| w.descriptor.scope.proposer == 0)
        .unwrap()
        .descriptor
        .clone();
    // Authentic publication does not promise availability. Model a run that
    // was used elsewhere before the owner sees this new request for it.
    nonce_windows::claim(
        &mut members[2].ledger,
        nonce_marker::installed().unwrap().as_ref(),
        old.id(),
        &old.scope,
        crate::store::nonce_windows::Claim {
            mask: 1,
            owner: [211; 32],
            transcript: [212; 32],
        },
    )
    .unwrap();
    absorb_events(&mut members[2], &wallet, &roots[0]);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let first = members[2]
        .fixed_held_sessions(&wallet, &txid)
        .unwrap()
        .remove(0);
    let review = members[2].review_motion(&wallet, &txid).unwrap();
    assert_eq!(
        members[2].commit_approval(&wallet, &Chain, &review, NOW),
        Err(SpendError::Signing)
    );
    let consent = members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        members[2].ledger.nonce_windows().unwrap().windows[&old.id()].used(),
        1
    );
    // Proposer 1 has a separate, usable pool. Its other signer approves it.
    absorb_events(&mut members[3], &wallet, &roots[1]);
    members[3]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review3 = members[3].review_motion(&wallet, &txid).unwrap();
    members[3]
        .commit_approval(&wallet, &Chain, &review3, NOW)
        .unwrap();
    if pressure {
        let ledger = &mut members[2].ledger;
        ledger
            .connection()
            .execute_batch("CREATE TABLE late_root_pressure(body BLOB NOT NULL) STRICT")
            .unwrap();
        let used = ledger
            .measured_resource_usage(5)
            .unwrap()
            .accounted
            .sql
            .total;
        ledger
            .connection()
            .execute(
                "INSERT INTO late_root_pressure VALUES(zeroblob(?1))",
                [56 * 1024 * 1024 - used - 4096],
            )
            .unwrap();
        assert_eq!(
            ledger.preflight_optional_sql(8192),
            Err(crate::store::orderings::LedgerError::Capacity)
        );
        ledger.fixed_test_fill_journal_capacity();
    }
    absorb_events(&mut members[2], &wallet, &roots[1]);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    if pressure {
        let manifest = members[2]
            .ledger
            .fixed_session_manifest(&txid, 1)
            .unwrap()
            .unwrap();
        members[2]
            .ledger
            .connection()
            .execute(
                "DELETE FROM fixed_inbox_slots WHERE txid=?1 AND author=1 AND kind=2",
                [txid.to_byte_array().as_slice()],
            )
            .unwrap();
        restart(&mut members[2], &layouts[2], "late-root-capacity");
        assert_eq!(
            members[2].ledger.fixed_session_manifest(&txid, 1).unwrap(),
            Some(manifest.clone())
        );
        // The artificial zero-growth log ceiling is not a checkpoint-space
        // test. Reopen restores production limits for this additional cut.
        members[2].ledger.checkpoint_journal_for_test().unwrap();
        restart(
            &mut members[2],
            &layouts[2],
            "late-root-capacity-checkpoint",
        );
        members[2]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        assert_eq!(
            members[2].ledger.fixed_session_manifest(&txid, 1).unwrap(),
            Some(manifest)
        );
        assert_eq!(
            members[2]
                .ledger
                .exact_authorization(&txid)
                .unwrap()
                .unwrap(),
            consent
        );
        // Reopening restores test production limits; reapply the pressure on
        // unreserved journal growth for the remaining signing/publication work.
        members[2].ledger.fixed_test_fill_journal_capacity();
    }
    let sessions = members[2].fixed_held_sessions(&wallet, &txid).unwrap();
    let second = sessions.iter().find(|s| s.profile().proposer == 1).unwrap();
    assert_ne!(first.id(), second.id());
    assert_ne!(first.facts(), second.facts());
    assert_eq!(first.review_commitment(), second.review_commitment());
    let shares = members[3]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[3].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[2], &wallet, &shares);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    for _ in 0..3 {
        match members[2].fixed_progress_pending(&wallet, NOW) {
            Ok(()) | Err(SpendError::Signing) => {}
            Err(e) => panic!("unexpected pending result: {e:?}"),
        }
        if members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
        {
            break;
        }
    }
    let after = members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(after.review_commitment, consent.review_commitment);
    assert_eq!(after.baseline_commitment, consent.baseline_commitment);
    assert_eq!(after.incarnation, consent.incarnation);
    assert_eq!(
        members[2].ledger.nonce_windows().unwrap().windows[&old.id()].used(),
        1,
        "the unusable run never got signed again"
    );
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap();
    assert!(members[2]
        .frost_hold(&wallet, &stored.psbt, &txid)
        .unwrap()
        .complete());
}

#[test]
fn fixed_closed_cleanup_crash_child() {
    let Ok(home) = std::env::var("MDK_FIXED_CLOSED_HOME") else {
        return;
    };
    let (mut members, _, wallet, _) = setup_threshold(3);
    let root = std::path::Path::new(&home);
    let layout = StoreLayout::beside(root, "member");
    restart(&mut members[0], &layout, "closed-crash-child");
    let events: Vec<Vec<u8>> =
        serde_json::from_slice(&std::fs::read(root.join("closure-events")).unwrap()).unwrap();
    let packets = events
        .into_iter()
        .map(|bytes| {
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            (value["pubkey"].as_str().unwrap().parse().unwrap(), bytes)
        })
        .collect::<Vec<_>>();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("MDK_FIXED_CLOSED_CUT").unwrap(),
    );
    absorb_events(&mut members[0], &wallet, &packets);
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    panic!("closure cut was not reached");
}

#[cfg(any(test, feature = "test-support"))]
#[test]
#[allow(clippy::needless_range_loop)]
fn fixed_threshold_closure_process_death_preserves_originals_and_replays_cleanup() {
    use crate::table::{cut::Cut, proposal_lifecycle::DeclineStatement};
    for cut in [
        Cut::FixedClosureJournal,
        Cut::FixedClosedSlotsRemoved,
        Cut::FixedClosedFilesRetired,
    ] {
        let (mut members, layouts, wallet, psbt) = setup_threshold(3);
        for seat in 1..5 {
            members[seat].fixed_publish_window(0, NOW).unwrap();
            let events = members[seat]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[seat].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[0], &wallet, &events);
            members[0].fixed_promote_ready_offers(19).unwrap();
        }
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "closure cuts", NOW)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let original = members[0]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap();
        let auth = members[0].ledger.exact_authorization(&txid).unwrap();
        let windows = members[0].ledger.nonce_windows().unwrap();
        let state = members[0].ledger.fixed_test_journal();
        let refs = state
            .fixed_acts
            .live_refs()
            .into_iter()
            .map(|r| (r.clone(), members[0].ledger.fixed_read(r).unwrap()))
            .collect::<Vec<_>>();
        let origin = members[0]
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .origin
            .unwrap()
            .proof;
        let mut events = Vec::new();
        for seat in 1..=3 {
            let proof = DeclineStatement::sign(
                &members[seat].context,
                txid,
                seat as u8,
                &members[seat].seal.secret,
            )
            .unwrap()
            .encode();
            let wallet_id = members[seat].identity.wallet_id;
            events.push(
                members[seat]
                    .mint(
                        &Payload::ProposalLifecycle {
                            wallet_id,
                            unsigned_txid: txid,
                            origin_stamp: Some(origin.clone()),
                            declines: vec![proof],
                        },
                        NOW,
                    )
                    .unwrap()
                    .event,
            );
        }
        let root = layouts[0].database.parent().unwrap();
        std::fs::write(
            root.join("closure-events"),
            serde_json::to_vec(&events).unwrap(),
        )
        .unwrap();
        let spare = root.join("spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[0].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "table::member::frost_session::tests::fixed_closed_cleanup_crash_child",
                "--nocapture",
            ])
            .env("MDK_FIXED_CLOSED_HOME", root)
            .env("MDK_FIXED_CLOSED_CUT", cut.name())
            .output()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
        restart(&mut members[0], &layouts[0], "closed-crash-reopen");
        assert!(
            members[0]
                .ledger
                .proposal_lifecycle(&txid)
                .unwrap()
                .unwrap()
                .closed_by_declines
        );
        assert!(members[0].ledger.fixed_work_closed(&txid).unwrap());
        // Cleanup has no chain-freshness or relay-delivery prerequisite.
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
        assert!(!members[0]
            .ledger
            .fixed_closed_cleanup_pending(&txid)
            .unwrap());
        assert!(members[0]
            .ledger
            .fixed_pending_payment(None)
            .unwrap()
            .is_none());
        assert_eq!(
            members[0].ledger.fixed_test_journal().fixed_acts.reserved,
            crate::store::fixed_capacity::FRAME
        );
        for (reference, bytes) in &refs {
            assert_eq!(members[0].ledger.fixed_read(reference).unwrap(), *bytes);
        }
        assert_eq!(members[0].ledger.exact_authorization(&txid).unwrap(), auth);
        assert_eq!(members[0].ledger.nonce_windows().unwrap(), windows);
        members[0].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[0], &layouts[0], "closed-after-checkpoint");
        assert_eq!(
            members[0]
                .fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            original
        );
        assert!(members[0]
            .ledger
            .fixed_pending_payment(None)
            .unwrap()
            .is_none());
    }
}

#[test]
#[allow(clippy::needless_range_loop)]
fn fixed_threshold_closure_preserves_signed_evidence_and_late_bitcoin_completion() {
    use crate::table::proposal_lifecycle::DeclineStatement;
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for seat in 1..5 {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let offers = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "threshold cleanup", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let original = members[0]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap()
        .manifest()
        .encode()
        .unwrap();
    let proposal = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    for seat in 1..5 {
        absorb_events(&mut members[seat], &wallet, &proposal);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    // Finish elsewhere but delay the final witness to member 0. An altered
    // enrolled client can later sign a decline as well; signatures cannot be
    // recalled by that otherwise-authentic statement.
    let r2 = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &r2, NOW)
        .unwrap();
    let shares = members[2]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[4], &wallet, &shares);
    members[4]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let r4 = members[4].review_motion(&wallet, &txid).unwrap();
    members[4]
        .commit_approval(&wallet, &Chain, &r4, NOW)
        .unwrap();
    let late = members[4]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[4].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    assert!(members[4]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let before = members[0].ledger.fixed_test_journal().fixed_acts;
    let approver_before = members[2].ledger.fixed_test_journal().fixed_acts;
    assert!(!approver_before.acts.is_empty());
    let approver_refs = approver_before
        .acts
        .values()
        .flat_map(|a| a.refs())
        .map(|r| (r.clone(), members[2].ledger.fixed_read(r).unwrap()))
        .collect::<Vec<_>>();
    let approver_windows = members[2].ledger.nonce_windows().unwrap();
    let nonce_state = members[0].ledger.nonce_windows().unwrap();
    let consent = members[0].ledger.exact_authorization(&txid).unwrap();
    let pause = members[0].ledger.pause_dispatch(&txid, [71; 32]).unwrap();
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    assert_eq!(members[0].ledger.fixed_test_journal().fixed_acts, before);
    members[0]
        .ledger
        .resume_dispatch(&txid, pause.dispatch_pause_generation, pause.generation)
        .unwrap();
    members[0]
        .ledger
        .set_proposal_chain_state(&txid, true, false, false)
        .unwrap();
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    assert_eq!(members[0].ledger.fixed_test_journal().fixed_acts, before);
    members[0]
        .ledger
        .set_proposal_chain_state(&txid, false, false, false)
        .unwrap();
    let origin = members[0]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap()
        .proof;
    let mut declined_events = Vec::new();
    for seat in 1..=3 {
        let statement = DeclineStatement::sign(
            &members[seat].context,
            txid,
            seat as u8,
            &members[seat].seal.secret,
        )
        .unwrap();
        let payload = Payload::ProposalLifecycle {
            wallet_id: members[seat].identity.wallet_id,
            unsigned_txid: txid,
            origin_stamp: Some(origin.clone()),
            declines: vec![statement.encode()],
        };
        let event = members[seat].mint(&payload, NOW).unwrap();
        let pair = (members[seat].publisher.public(), event.event);
        declined_events.push(pair.clone());
        let turn = absorb_events(&mut members[0], &wallet, &[pair]);
        assert_eq!(turn.refused, Default::default());
        if seat < 3 {
            assert!(!members[0].ledger.fixed_work_closed(&txid).unwrap());
            assert_eq!(
                members[0].ledger.fixed_test_journal().fixed_acts,
                before,
                "below threshold must keep live promises"
            );
        }
    }
    assert!(members[0].ledger.fixed_work_closed(&txid).unwrap());
    absorb_events(&mut members[2], &wallet, &declined_events);
    assert!(members[2].ledger.fixed_work_closed(&txid).unwrap());
    members[2].fixed_progress_pending(&wallet, NOW).unwrap();
    assert_eq!(members[2].ledger.nonce_windows().unwrap(), approver_windows);
    for (reference, bytes) in &approver_refs {
        assert_eq!(members[2].ledger.fixed_read(reference).unwrap(), *bytes);
    }
    assert!(members[2]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .acts
        .values()
        .all(|a| a.remaining == 0));
    members[2].ledger.checkpoint_journal_for_test().unwrap();
    restart(&mut members[2], &layouts[2], "closed-approver");
    for (reference, bytes) in &approver_refs {
        assert_eq!(members[2].ledger.fixed_read(reference).unwrap(), *bytes);
    }
    assert!(members[0]
        .ledger
        .fixed_closed_cleanup_pending(&txid)
        .unwrap());
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    assert!(!members[0]
        .ledger
        .fixed_closed_cleanup_pending(&txid)
        .unwrap());
    assert_eq!(
        members[0].ledger.fixed_test_journal().fixed_acts.reserved,
        crate::store::fixed_capacity::FRAME
    );
    assert!(members[0]
        .ledger
        .fixed_pending_payment(None)
        .unwrap()
        .is_none());
    assert_eq!(members[0].ledger.fixed_input_future().unwrap(), 0);
    assert_eq!(
        members[0].ledger.exact_authorization(&txid).unwrap(),
        consent
    );
    assert_eq!(members[0].ledger.nonce_windows().unwrap(), nonce_state);
    assert_eq!(
        members[0]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap(),
        original
    );
    members[0].ledger.checkpoint_journal_for_test().unwrap();
    restart(&mut members[0], &layouts[0], "fixed-closed");
    assert_eq!(
        members[0]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap(),
        original
    );
    let closed = members[0].ledger.fixed_test_journal().fixed_acts;
    absorb_events(&mut members[0], &wallet, &declined_events);
    assert_eq!(
        members[0].ledger.fixed_test_journal().fixed_acts,
        closed,
        "repeated closure cannot refund twice"
    );
    absorb_events(&mut members[0], &wallet, &late);
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    assert!(members[0]
        .frost_hold(&wallet, &stored.psbt, &txid)
        .unwrap()
        .complete());
    assert!(members[0]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    assert_eq!(
        members[0].ledger.exact_authorization(&txid).unwrap(),
        consent
    );
    assert_eq!(members[0].ledger.nonce_windows().unwrap(), nonce_state);
    members[0].fixed_repair_completed(&wallet, NOW).unwrap();
    assert!(members[0]
        .ledger
        .fixed_public_recovery_payment(None)
        .is_none());
    assert_eq!(
        members[0].ledger.fixed_test_journal().fixed_acts.reserved,
        crate::store::fixed_capacity::FRAME
    );
    // An observer that never reserved private work learns closure before the
    // complete witness. It still stores and verifies the Bitcoin evidence.
    assert!(members[1].ledger.fixed_payment(&txid).unwrap().is_none());
    let observer_windows = members[1].ledger.nonce_windows().unwrap();
    absorb_events(&mut members[1], &wallet, &declined_events);
    assert!(
        members[1]
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .closed_by_declines
    );
    absorb_events(&mut members[1], &wallet, &late);
    members[1].fixed_repair_completed(&wallet, NOW).unwrap();
    assert!(members[1].ledger.fixed_work_closed(&txid).unwrap());
    assert!(members[1]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    assert_eq!(
        members[1].ledger.fixed_test_journal().fixed_acts.reserved,
        crate::store::fixed_capacity::FRAME
    );
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), observer_windows);
    assert!(members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
}

#[test]
fn authenticated_own_manifest_recovers_an_approved_prefix_without_the_spending_share() {
    recover_approved_proposer_prefix(false);
}

#[test]
fn authenticated_own_manifest_recovers_waiting_consent_before_any_plan() {
    recover_approved_proposer_prefix(true);
}

fn recover_approved_proposer_prefix(waiting: bool) {
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    use crate::table::nonce_marker;
    fn copy_store(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let e = entry.unwrap();
            let target = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_store(&e.path(), &target)
            } else {
                std::fs::copy(e.path(), target).unwrap();
            }
        }
    }
    for different_host in [false, true] {
        let original_host = std::sync::Arc::new(nonce_marker::MemoryMarker::default());
        nonce_marker::install_for_this_thread(original_host.clone());
        let (mut members, layouts, wallet, psbt) = setup_threshold(3);
        for seat in 1..5 {
            members[seat].fixed_publish_window(0, NOW).unwrap();
            let offers = members[seat]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[seat].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[0], &wallet, &offers);
            members[0].fixed_promote_ready_offers(19).unwrap();
        }
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "own history", NOW)
            .unwrap();
        let txid = review.txid();
        let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
        let context = members[0].fixed_context(&wallet, &stored.psbt, 0).unwrap();
        let plan = members[0]
            .fixed_proposer_plan(&context, &stored)
            .unwrap()
            .unwrap();
        let root = layouts[0].database.parent().unwrap();
        let no_consent = root.with_extension("without-consent");
        let spare = root.with_extension("open-spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[0].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        copy_store(root, &no_consent);
        restart(&mut members[0], &layouts[0], "before-own-approval");
        let authority = ExactAuthorization {
            txid,
            outpoints: review.inputs.clone(),
            baseline_commitment: review.baseline_commitment,
            review_commitment: plan.review().unwrap(),
            terms_id: review.terms_id,
            incarnation: review.incarnation,
            recovered: false,
            state: LatchState::Signing,
        };
        if waiting {
            members[0]
                .ledger
                .fixed_prepare_signing_payment(
                    txid,
                    context.profile(),
                    review.baseline_commitment,
                    0,
                )
                .unwrap();
            crate::table::fixed_proposing::authorize_payment(&mut members[0].ledger, &authority)
                .unwrap();
            assert!(members[0]
                .ledger
                .fixed_proposer_for_payment(&txid, 0)
                .unwrap()
                .is_none());
        } else {
            crate::table::fixed_proposing::authorize(&mut members[0].ledger, &plan, &authority)
                .unwrap();
        }
        let prefix = root.with_extension("approved-prefix");
        drop(std::mem::replace(
            &mut members[0].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        copy_store(root, &prefix);
        restart(&mut members[0], &layouts[0], "own-history-live");
        members[0]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
        let p = members[0]
            .ledger
            .fixed_proposer(plan.id().unwrap())
            .unwrap();
        let expected_assignments = members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .proposers
            .assigned;
        let expected_manifest = members[0]
            .ledger
            .fixed_read(p.manifest.as_ref().unwrap())
            .unwrap();
        let expected_originals = members[0]
            .ledger
            .fixed_read(p.originals.as_ref().unwrap())
            .unwrap();
        let originals =
            crate::table::fixed_proposing::decode_originals(&expected_originals).unwrap();
        let mut forwarded = Vec::new();
        for seal in &originals {
            let wrap = crate::envelope::build::wrap_retained_seal(
                &members[1].stream,
                &members[1].publisher,
                &members[1].identity.wallet_id,
                seal,
                NOW,
                &mut OsEntropy,
            )
            .unwrap();
            forwarded.push((members[1].publisher.public(), wrap.event));
        }
        for seat in [1usize, 2] {
            absorb_events(&mut members[seat], &wallet, &forwarded);
            members[seat]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
        }
        let restored_host = if different_host {
            std::sync::Arc::new(nonce_marker::MemoryMarker::default())
        } else {
            original_host.clone()
        };
        nonce_marker::install_for_this_thread(restored_host.clone());
        let prefix_layout = StoreLayout::beside(&prefix, "member");
        restart(&mut members[0], &prefix_layout, "own-history-prefix");
        members[0].frost_share = None;
        let windows = members[0].ledger.nonce_windows().unwrap();
        let assignments = members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .proposers
            .assigned;
        assert!(members[0]
            .ledger
            .fixed_proposer_for_payment(&txid, 0)
            .unwrap()
            .is_none_or(|p| p.manifest.is_none()));
        absorb_events(&mut members[0], &wallet, &forwarded);
        members[0]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let recovered = members[0]
            .ledger
            .fixed_proposer(plan.id().unwrap())
            .unwrap();
        assert_eq!(
            members[0]
                .ledger
                .fixed_read(recovered.manifest.as_ref().unwrap())
                .unwrap(),
            expected_manifest
        );
        assert_eq!(
            members[0]
                .ledger
                .fixed_read(recovered.originals.as_ref().unwrap())
                .unwrap(),
            expected_originals
        );
        assert_eq!(members[0].ledger.nonce_windows().unwrap(), windows);
        assert_eq!(
            members[0]
                .ledger
                .fixed_test_journal()
                .fixed_acts
                .proposers
                .assigned,
            expected_assignments
        );
        if !waiting {
            assert_eq!(assignments, expected_assignments);
        }
        let after = members[0]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap();
        assert!(!after.recovered);
        assert_eq!(after.review_commitment, authority.review_commitment);
        assert_eq!(after.incarnation, authority.incarnation);
        members[0].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[0], &prefix_layout, "own-history-result");
        members[0]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
        assert!(!members[0].ledger.owed().unwrap().is_empty());
        for seat in [1usize, 2] {
            nonce_marker::install_for_this_thread(original_host.clone());
            let r = members[seat].review_motion(&wallet, &txid).unwrap();
            members[seat]
                .commit_approval(&wallet, &Chain, &r, NOW)
                .unwrap();
            let shares = members[seat]
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| (members[seat].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            nonce_marker::install_for_this_thread(restored_host.clone());
            absorb_events(&mut members[0], &wallet, &shares);
            members[0]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
        }
        assert!(members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        let final_payment = members[0].ledger.motion(&txid).unwrap().unwrap();
        assert!(members[0]
            .frost_hold(&wallet, &final_payment.psbt, &txid)
            .unwrap()
            .complete());
        assert_eq!(members[0].ledger.nonce_windows().unwrap(), windows);
        assert!(members[0].frost_share.is_none());
        // The same proof received by a history with no human consent is
        // liability/signature evidence only. It must fence Decline without
        // silently granting permission to sign further sessions.
        let no_consent_layout = StoreLayout::beside(&no_consent, "member");
        restart(
            &mut members[0],
            &no_consent_layout,
            "own-proof-without-consent",
        );
        let windows = members[0].ledger.nonce_windows().unwrap();
        assert!(members[0]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        absorb_events(&mut members[0], &wallet, &forwarded);
        members[0]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let evidence = members[0]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap();
        assert!(evidence.recovered);
        assert_ne!(evidence.review_commitment, authority.review_commitment);
        assert!(members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .acts
            .is_empty());
        assert!(members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .proposers
            .entries
            .is_empty());
        assert!(!members[0].proposal_decline_eligible(&txid).unwrap());
        members[0]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
        assert_eq!(
            members[0].ledger.exact_authorization(&txid).unwrap(),
            Some(evidence)
        );
        assert_eq!(members[0].ledger.nonce_windows().unwrap(), windows);
    }
}

#[test]
fn a_recovered_own_approval_is_durable_liability_evidence_not_human_consent() {
    fn copy_store(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let path = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_store(&e.path(), &path)
            } else {
                std::fs::copy(e.path(), path).unwrap();
            }
        }
    }
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for seat in [1usize, 2] {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let offers = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let r = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "own approval evidence", NOW)
        .unwrap();
    let txid = r.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &r, NOW)
        .unwrap();
    let root_packet = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[1], &wallet, &root_packet);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let root = layouts[1].database.parent().unwrap();
    let before = root.with_extension("before-approval");
    let spare = root.with_extension("spare-before-approval");
    std::fs::create_dir_all(&spare).unwrap();
    drop(std::mem::replace(
        &mut members[1].ledger,
        Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
    ));
    copy_store(root, &before);
    restart(&mut members[1], &layouts[1], "live-own-approval");
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let packets = members[1]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    assert!(!packets.is_empty());
    let restored = StoreLayout::beside(&before, "member");
    restart(&mut members[1], &restored, "restored-own-approval");
    members[1].frost_share = None;
    let windows = members[1].ledger.nonce_windows().unwrap();
    assert!(members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    absorb_events(&mut members[1], &wallet, &packets);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let auth = members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .expect("verified own shares must create durable liability evidence");
    assert!(auth.recovered);
    assert_ne!(Some(auth.review_commitment), review.payment_commitment);
    assert!(!members[1].proposal_decline_eligible(&txid).unwrap());
    assert!(members[1]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .acts
        .is_empty());
    // The approval's own positions now read as used, with no claim receipt:
    // no later context can take them from this rolled-back copy.
    let checked = members[1]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let mut expected = windows.clone();
    for (window, mask) in &checked.plan(1, &groups).unwrap().claims {
        expected.windows.get_mut(window).unwrap().skipped |= mask;
    }
    assert_ne!(expected, windows);
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), expected);
    members[1].ledger.checkpoint_journal_for_test().unwrap();
    restart(&mut members[1], &restored, "own-approval-evidence-reopen");
    assert_eq!(
        members[1].ledger.exact_authorization(&txid).unwrap(),
        Some(auth)
    );
    assert!(!members[1].proposal_decline_eligible(&txid).unwrap());
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), expected);
}

#[test]
fn a_saved_own_approval_repairs_waiting_and_prepared_prefixes_without_signing() {
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    use crate::table::nonce_marker;
    fn copy_store(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let path = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_store(&e.path(), &path)
            } else {
                std::fs::copy(e.path(), path).unwrap();
            }
        }
    }
    for prepared in [false, true] {
        let marker = std::sync::Arc::new(nonce_marker::MemoryMarker::default());
        nonce_marker::install_for_this_thread(marker.clone());
        let (mut members, layouts, wallet, psbt) = setup_threshold(3);
        for seat in [1usize, 2] {
            members[seat].fixed_publish_window(0, NOW).unwrap();
            let offers = members[seat]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[seat].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[0], &wallet, &offers);
            members[0].fixed_promote_ready_offers(19).unwrap();
        }
        let r = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "recover original approval", NOW)
            .unwrap();
        let txid = r.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &r, NOW)
            .unwrap();
        let proposal = payment_events(&members[0], txid);
        absorb_events(&mut members[1], &wallet, &proposal);
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let checked = members[1]
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap();
        let review = members[1].review_motion(&wallet, &txid).unwrap();
        members[1]
            .ledger
            .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
            .unwrap();
        let authority = ExactAuthorization {
            txid,
            outpoints: review.inputs.clone(),
            baseline_commitment: checked.baseline(),
            review_commitment: checked.review_commitment(),
            terms_id: review.terms_id,
            incarnation: review.incarnation,
            recovered: false,
            state: LatchState::Signing,
        };
        crate::table::fixed_proposing::authorize_payment(&mut members[1].ledger, &authority)
            .unwrap();
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & 2 != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        let plan = checked.plan(1, &groups).unwrap();
        let id = plan.id().unwrap();
        if prepared {
            members[1]
                .ledger
                .fixed_prepare_act(&checked, 1, &groups, &checked.manifest().encode().unwrap())
                .unwrap();
        }
        let root = layouts[1].database.parent().unwrap();
        let prefix = root.with_extension("approval-prefix");
        let spare = root.with_extension("approval-spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[1].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        copy_store(root, &prefix);
        restart(&mut members[1], &layouts[1], "live-approval-result");
        members[1]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let live = members[1].ledger.fixed_act(id).unwrap();
        let expected = members[1]
            .ledger
            .fixed_read(live.result.as_ref().unwrap())
            .unwrap();
        let original = members[1]
            .ledger
            .fixed_read(live.publication.as_ref().unwrap())
            .unwrap();
        let packets = payment_events(&members[1], txid);
        let restored = StoreLayout::beside(&prefix, "member");
        restart(&mut members[1], &restored, "old-approval-result");
        members[1].frost_share = None;
        let before = members[1].ledger.nonce_windows().unwrap();
        marker.set_unavailable(true);
        let turn = absorb_events(&mut members[1], &wallet, &packets);
        assert_eq!(turn.refused, Default::default());
        let outcome = members[1].fixed_test_finish_public_inbox(&wallet, NOW);
        marker.set_unavailable(false);
        outcome.unwrap();
        let restored_act = members[1].ledger.fixed_act(id).unwrap();
        assert_eq!(
            members[1]
                .ledger
                .fixed_read(restored_act.result.as_ref().unwrap())
                .unwrap(),
            expected
        );
        assert_eq!(
            members[1]
                .ledger
                .fixed_read(restored_act.publication.as_ref().unwrap())
                .unwrap(),
            original
        );
        let after = members[1].ledger.nonce_windows().unwrap();
        for (window, mask) in &plan.claims {
            assert_eq!(
                after.windows[window].claims, before.windows[window].claims,
                "public recovery must not invent host claims"
            );
            assert_eq!(after.windows[window].used() & mask, *mask);
        }
        let auth = members[1]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap();
        assert!(!auth.recovered);
        assert_eq!(auth.review_commitment, authority.review_commitment);
        members[1].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[1], &restored, "recovered-approval-result");
        members[1]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        marker.set_unavailable(true);
        let outcome = members[1].fixed_progress_pending(&wallet, NOW);
        marker.set_unavailable(false);
        outcome.unwrap();
        assert!(members[1].ledger.fixed_delivery_projected(id).unwrap());
        assert!(members[1].frost_share.is_none());
        assert_eq!(members[1].ledger.nonce_windows().unwrap(), after);
        // Losing only the public result/original files is repairable from the
        // already accepted authentic original, even without relay redelivery.
        let held = members[1].ledger.fixed_act(id).unwrap();
        for reference in [
            held.result.as_ref().unwrap(),
            held.publication.as_ref().unwrap(),
        ] {
            let path = restored
                .signing
                .join("objects")
                .join(crate::socket::event::lower_hex(&reference.digest));
            std::fs::rename(
                &path,
                prefix.join(format!("missing-{}", reference.kind as u8)),
            )
            .unwrap();
        }
        let protected = members[1].ledger.fixed_test_journal().fixed_acts;
        marker.set_unavailable(true);
        let repaired = members[1].fixed_progress_pending(&wallet, NOW);
        marker.set_unavailable(false);
        repaired.unwrap();
        assert_eq!(
            members[1]
                .ledger
                .fixed_read(held.result.as_ref().unwrap())
                .unwrap(),
            expected
        );
        assert_eq!(
            members[1]
                .ledger
                .fixed_read(held.publication.as_ref().unwrap())
                .unwrap(),
            original
        );
        assert_eq!(members[1].ledger.fixed_test_journal().fixed_acts, protected);
        assert_eq!(members[1].ledger.nonce_windows().unwrap(), after);
    }
}

#[test]
fn retired_fixed_work_recovers_final_delivery_without_spending_keys() {
    let (mut members, layouts, wallet, psbt) = setup_quorum(2, 2);
    members[1].fixed_publish_window(0, NOW).unwrap();
    let offers = members[1]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "public repair", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .fixed_commit_proposer(&wallet, &Chain, &review, None, NOW)
        .unwrap();
    let proposal = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let payment = members[1].ledger.fixed_payment(&txid).unwrap().unwrap();
    assert!(payment.private_work_retired);
    let witness = members[1]
        .ledger
        .fixed_read(payment.completion.as_ref().unwrap())
        .unwrap();
    let original = members[1]
        .ledger
        .fixed_read(payment.publication.as_ref().unwrap())
        .unwrap();
    let windows = members[1].ledger.nonce_windows().unwrap();
    let auth = members[1].ledger.exact_authorization(&txid).unwrap();
    // Lose only the reconstructable SQL delivery projection, as on rollback.
    members[1]
        .ledger
        .connection()
        .execute(
            "DELETE FROM outbox WHERE txid=?1",
            [txid.to_byte_array().as_slice()],
        )
        .unwrap();
    members[1]
        .ledger
        .connection()
        .execute(
            "DELETE FROM local_delivery_consumption WHERE scope=?1",
            [payment.owner.as_slice()],
        )
        .unwrap();
    restart(&mut members[1], &layouts[1], "fixed-after-cleanup");
    assert_eq!(
        members[1].ledger.fixed_public_recovery_payment(None),
        Some(txid)
    );
    members[1].frost_share = None;
    members[1]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    members[1].fixed_repair_completed(&wallet, NOW).unwrap();
    assert!(members[1]
        .ledger
        .fixed_completion_delivery_projected(&txid)
        .unwrap());
    assert_eq!(members[1].ledger.fixed_public_recovery_payment(None), None);
    let repaired = members[1].ledger.fixed_payment(&txid).unwrap().unwrap();
    assert_eq!(
        members[1]
            .ledger
            .fixed_read(repaired.completion.as_ref().unwrap())
            .unwrap(),
        witness
    );
    assert_eq!(
        members[1]
            .ledger
            .fixed_read(repaired.publication.as_ref().unwrap())
            .unwrap(),
        original
    );
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), windows);
    assert_eq!(members[1].ledger.exact_authorization(&txid).unwrap(), auth);
    assert!(members[1]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .acts
        .is_empty());
}

#[test]
fn approval_outside_the_first_fixed_group_is_saved_and_can_complete() {
    let (mut members, _, wallet, psbt) = setup_threshold(3);
    // The first proposer has only enough offers for group {0,1,4}.
    for owner in [1usize, 4] {
        members[owner].fixed_publish_window(0, NOW).unwrap();
        let events = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &events);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "original note", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let original = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    for seat in [1usize, 2, 3] {
        absorb_events(&mut members[seat], &wallet, &original);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let review = members[seat].review_motion(&wallet, &txid).unwrap();
        members[seat]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        assert!(members[seat]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_some());
    }
    let consent = members[2].ledger.exact_authorization(&txid).unwrap();
    // Members 0 and 4 now stay away. Peers 1 and 3 supply only proposer 2.
    for owner in [1usize, 3] {
        members[owner].fixed_publish_window(2, NOW).unwrap();
        let events = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[2], &wallet, &events);
        members[2].fixed_promote_ready_offers(19).unwrap();
    }
    for _ in 0..2 {
        members[2].progress_signing_pending(&wallet, NOW).unwrap();
    }
    let new_session = members[2]
        .fixed_held_sessions(&wallet, &txid)
        .unwrap()
        .into_iter()
        .find(|s| s.profile().proposer == 2)
        .unwrap();
    assert_eq!(new_session.manifest().groups.len(), 1);
    assert_eq!(new_session.manifest().groups[0].mask, 14);
    assert!(
        new_session.manifest().proposal.memo.is_empty(),
        "forwarded prose must not become our own note"
    );
    let proposal = members[2]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    for seat in [1usize, 3] {
        absorb_events(&mut members[seat], &wallet, &proposal);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        for _ in 0..2 {
            members[seat]
                .progress_signing_pending(&wallet, NOW)
                .unwrap();
        }
        let shares = members[seat]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[2], &wallet, &shares);
        members[2]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    let saved = members[2].ledger.motion(&txid).unwrap().unwrap();
    assert!(members[2]
        .frost_hold(&wallet, &saved.psbt, &txid)
        .unwrap()
        .complete());
    assert_eq!(
        members[2]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .unwrap()
            .review_commitment,
        consent.unwrap().review_commitment
    );
}

#[test]
fn verified_signers_bridge_partial_fixed_groups_without_another_approval() {
    signer_bridge_delivery(false);
}

#[test]
fn late_nonce_supply_keeps_existing_approval_runnable() {
    signer_bridge_delivery(true);
}

fn signer_bridge_delivery(late_supply: bool) {
    use crate::motion::{nonce_selection, sign_protocol};
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for owner in [1usize, 2, 4] {
        members[owner].fixed_publish_window(0, NOW).unwrap();
        let events = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &events);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    assert_eq!(
        members[0]
            .ledger
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM proposal_state WHERE fixed_planning_due=1",
                [],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
        0,
        "offers before local approval create no planning obligation"
    );
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "partial coverage", NOW)
        .unwrap();
    let txid = review.txid();
    let context = members[0]
        .fixed_context(&wallet, &psbt.serialize(), 0)
        .unwrap();
    let mut offers = members[0].ledger.fixed_held_offers().unwrap();
    // With one allocatable nonce from 1/2 and two from 4, two groups cover
    // more signers than {0,1,2}. This is a valid local allocation preference.
    for (seat, _, free) in &mut offers {
        *free = if *seat == 4 { 3 } else { 1 };
    }
    let selected = nonce_selection::select(context.profile(), &offers)
        .unwrap()
        .unwrap();
    assert_eq!(
        selected.groups.iter().map(|g| g.mask).collect::<Vec<_>>(),
        vec![19, 21]
    );
    let origin = members[0]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap()
        .origin
        .unwrap();
    let plan = context
        .prepare_proposal(
            sign_protocol::Proposal {
                proposer: 0,
                psbt: psbt.serialize(),
                origin_stamp: origin.proof,
                memo: "partial coverage".into(),
                replaces: None,
            },
            selected.offers,
            selected.groups,
        )
        .unwrap();
    crate::table::fixed_proposing::authorize(
        &mut members[0].ledger,
        &plan,
        &ExactAuthorization {
            txid,
            outpoints: review.inputs.clone(),
            baseline_commitment: review.baseline_commitment,
            review_commitment: plan.review().unwrap(),
            terms_id: review.terms_id,
            incarnation: review.incarnation,
            recovered: false,
            state: LatchState::Signing,
        },
    )
    .unwrap();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let original = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    for seat in [1usize, 2] {
        absorb_events(&mut members[seat], &wallet, &original);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let review = members[seat].review_motion(&wallet, &txid).unwrap();
        members[seat]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
    }
    // Seat 4 is absent. Every active signer is represented, but there is no
    // complete group. Offers for proposer 1 can form exactly {0,1,2}.
    let provide_offers = |members: &mut [Member]| {
        for owner in [0usize, 2] {
            members[owner].fixed_publish_window(1, NOW).unwrap();
            let events = members[owner]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[owner].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[1], &wallet, &events);
            members[1].fixed_promote_ready_offers(19).unwrap();
        }
    };
    if !late_supply {
        provide_offers(&mut members);
        members[1].ledger.musig2_chain_checked(txid, true);
        members[1].fixed_progress_pending(&wallet, NOW).unwrap();
        assert!(members[1]
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .is_none());
    }
    let before = members[1].ledger.exact_authorization(&txid).unwrap();
    let deadline = checked_delivery_fixture(&mut members[1], &txid, NOW);
    assert_eq!(members[1].signing_delivery_deadline(NOW).unwrap(), None);
    // Our own contribution plus the proposer are insufficient evidence to
    // create extra work. A fabricated third-party share must not change that.
    let first = members[1]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    let bogus = sign_protocol::Approval {
        manifest: first.id(),
        author: 2,
        contributions: vec![sign_protocol::Contribution {
            group: 21,
            partials: vec![[1; 32]],
        }],
    };
    let wallet_id = members[2].identity.wallet_id;
    let packet = members[2]
        .mint(
            &Payload::FixedSigning {
                wallet_id,
                unsigned_txid: txid,
                body: bogus.encode().unwrap(),
            },
            NOW,
        )
        .unwrap();
    let public = members[2].publisher.public();
    absorb_events(&mut members[1], &wallet, &[(public, packet.event)]);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    members[1].progress_signing_pending(&wallet, NOW).unwrap();
    assert!(members[1]
        .ledger
        .fixed_proposer_for_payment(&txid, 1)
        .unwrap()
        .is_none());
    assert_eq!(
        members[1].signing_delivery_deadline(NOW).unwrap(),
        None,
        "a forged share cannot wake extra signing work"
    );
    // Only a genuine contribution from member 2 establishes the missing group.
    let shares = members[2]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    let consumed_before = members[1]
        .ledger
        .nonce_windows()
        .unwrap()
        .windows
        .into_iter()
        .map(|(id, w)| (id, w.used()))
        .collect::<BTreeMap<_, _>>();
    absorb_events(&mut members[1], &wallet, &shares);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    for (id, window) in members[1].ledger.nonce_windows().unwrap().windows {
        assert_eq!(
            window.used(),
            consumed_before.get(&id).copied().unwrap_or(0),
            "verified input may prepare work but cannot consume signing nonces"
        );
    }
    if late_supply {
        assert!(members[1]
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .is_none());
        assert_eq!(members[1].signing_delivery_deadline(NOW).unwrap(), None);
        provide_offers(&mut members);
        assert_eq!(
            members[1].signing_delivery_deadline(deadline).unwrap(),
            None,
            "late supply cannot extend the previous execution window"
        );
        members[1].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[1], &layouts[1], "late-supply-delivery");
        members[1].ledger.musig2_chain_checked(txid, true);
    } else {
        let planned = members[1]
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .unwrap();
        assert!(
            planned.manifest.is_none(),
            "the ordinary executor still owns signature production"
        );
    }
    let eligible = members[1].signing_delivery_deadline(NOW).unwrap();
    for _ in 0..2 {
        members[1].progress_signing_pending(&wallet, NOW).unwrap();
    }
    assert!(
        members[1]
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .is_some(),
        "the verified active group needs its one new fixed session"
    );
    assert_eq!(
        eligible,
        Some(deadline),
        "newly usable approved groups must remain runnable after a read"
    );
    let once = members[1]
        .ledger
        .fixed_proposer_for_payment(&txid, 1)
        .unwrap()
        .unwrap();
    let binding = members[1]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .proposers
        .assigned;
    for owner in [0usize, 2] {
        let duplicate = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[1], &wallet, &duplicate);
        members[1].fixed_promote_ready_offers(19).unwrap();
    }
    assert_eq!(
        members[1]
            .ledger
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM proposal_state WHERE fixed_planning_due=1",
                [],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
        0,
        "old offers cannot recreate already checked planning work"
    );
    // Delayed copies cannot create another own session or allocate new runs.
    absorb_events(&mut members[1], &wallet, &shares);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    for _ in 0..3 {
        members[1].progress_signing_pending(&wallet, NOW).unwrap();
    }
    assert_eq!(
        members[1]
            .ledger
            .fixed_proposer_for_payment(&txid, 1)
            .unwrap()
            .unwrap(),
        once
    );
    assert_eq!(
        members[1]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .proposers
            .assigned,
        binding
    );

    let proposal = members[1]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    for seat in [0usize, 2] {
        absorb_events(&mut members[seat], &wallet, &proposal);
        for _ in 0..2 {
            members[seat]
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
            members[seat]
                .progress_signing_pending(&wallet, NOW)
                .unwrap();
        }
        let messages = members[seat]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[1], &wallet, &messages);
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    let stored = members[1].ledger.motion(&txid).unwrap().unwrap();
    assert!(members[1]
        .frost_hold(&wallet, &stored.psbt, &txid)
        .unwrap()
        .complete());
    assert_eq!(
        members[1].ledger.exact_authorization(&txid).unwrap(),
        before
    );
}

#[test]
fn a_complete_fixed_payment_arriving_first_is_public_and_broadcastable() {
    let (mut members, layouts, wallet, psbt) = setup_threshold(2);
    members[1].fixed_publish_window(0, NOW).unwrap();
    let offers = members[1]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "final first", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposal = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[0].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let completed = members[1]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    assert_eq!(completed.len(), 1);
    let before = members[2].ledger.nonce_windows().unwrap();
    let mut invalid = members[1].ledger.fixed_completion_payload(&txid).unwrap();
    if let Payload::PsbtWithTerms { psbt, .. } = &mut invalid {
        let mut p = bitcoin::Psbt::deserialize(psbt).unwrap();
        let mut signature = p.inputs[0].tap_key_sig.unwrap();
        let mut raw = signature.signature.serialize();
        raw[63] ^= 1;
        signature.signature = bitcoin::secp256k1::schnorr::Signature::from_slice(&raw).unwrap();
        p.inputs[0].tap_key_sig = Some(signature);
        *psbt = p.serialize();
    }
    let bad = members[1].mint(&invalid, NOW).unwrap();
    let publisher = members[1].publisher.public();
    assert!(
        absorb_events(&mut members[2], &wallet, &[(publisher, bad.event)])
            .refused
            .not_ours
            > 0
    );
    assert!(members[2].ledger.motion(&txid).unwrap().is_none());
    let turn = absorb_events(&mut members[2], &wallet, &completed);
    assert_eq!(turn.refused, Default::default());
    assert!(
        members[2].ledger.fixed_payment(&txid).unwrap().is_some(),
        "complete-first must use the fixed public witness store"
    );

    assert!(members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert_eq!(members[2].ledger.nonce_windows().unwrap(), before);
    restart(&mut members[2], &layouts[2], "complete-first");
    members[2].frost_share = None;
    members[2]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    members[2].fixed_repair_completed(&wallet, NOW).unwrap();
    let status = members[2].frost_status(&txid).unwrap();
    assert_eq!(status.state, "complete");
    assert!(!status.approved && !status.signature_saved);
    let handoff = members[2]
        .begin_broadcast_dispatch(&wallet, &Chain, &txid, NOW)
        .unwrap()
        .expect("public observer can broadcast a valid witness");
    handoff.send(&Chain);
    assert!(members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert_eq!(members[2].ledger.nonce_windows().unwrap(), before);
}

#[test]
fn fixed_completion_intake_crash_child() {
    let Ok(home) = std::env::var("MDK_FIXED_COMPLETION_OBSERVER") else {
        return;
    };
    let (mut members, _, wallet, _) = setup_threshold(2);
    let layout = StoreLayout::beside(std::path::Path::new(&home), "member");
    restart(&mut members[2], &layout, "completion-crash-child");
    members[2].frost_share = None;
    let bytes = std::fs::read(std::env::var("MDK_FIXED_COMPLETION_EVENT").unwrap()).unwrap();
    let event: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let publisher = event["pubkey"].as_str().unwrap().parse().unwrap();
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("MDK_FIXED_COMPLETION_CUT").unwrap(),
    );
    absorb_events(&mut members[2], &wallet, &[(publisher, bytes)]);
    panic!("the requested completion cut was not reached");
}

#[test]
fn complete_first_recovers_from_process_death_without_redelivery() {
    for cut in ["admission-prepared", "after-inbound-commit"] {
        let (mut members, layouts, wallet, psbt) = setup_threshold(2);
        members[1].fixed_publish_window(0, NOW).unwrap();
        let offers = members[1]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[1].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "crash completion", NOW)
            .unwrap();
        let txid = review.txid();
        members[0]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let proposal = members[0]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[0].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[1], &wallet, &proposal);
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let review = members[1].review_motion(&wallet, &txid).unwrap();
        members[1]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let final_packet = members[1]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .find(|r| r.txid == Some(txid))
            .unwrap()
            .event_json;
        let root = layouts[2].database.parent().unwrap();
        let event_path = root.join("completion-event.json");
        std::fs::write(&event_path, &final_packet).unwrap();
        let spare = root.join("spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[2].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "table::member::frost_session::tests::fixed_completion_intake_crash_child",
                "--nocapture",
            ])
            .env("MDK_FIXED_COMPLETION_OBSERVER", root)
            .env("MDK_FIXED_COMPLETION_EVENT", event_path)
            .env("MDK_FIXED_COMPLETION_CUT", cut)
            .status()
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(
                result.signal(),
                Some(if cut == "admission-prepared" { 9 } else { 6 })
            );
        }
        assert!(!result.success());
        restart(&mut members[2], &layouts[2], cut);
        members[2].frost_share = None;
        assert_eq!(
            members[2].ledger.fixed_public_recovery_payment(None),
            Some(txid)
        );
        members[2]
            .observe_proposal_chain(&txid, &review.inputs, &Chain)
            .unwrap();
        // Direct dispatch is also allowed to restore the public witness;
        // it does not depend on a prior driver/recovery turn being scheduled.
        let handoff = members[2]
            .begin_broadcast_dispatch(&wallet, &Chain, &txid, NOW)
            .unwrap();
        assert!(handoff.is_some());
        members[2].fixed_repair_completed(&wallet, NOW).unwrap();
        assert!(members[2]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());

        assert!(members[2]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        assert!(members[2]
            .ledger
            .nonce_windows()
            .unwrap()
            .windows
            .is_empty());
        assert!(
            members[2]
                .begin_broadcast_dispatch(&wallet, &Chain, &txid, NOW)
                .unwrap()
                .is_none(),
            "a second immediate dispatch remains paced"
        );
    }
}

#[test]
fn a_members_signature_cannot_claim_another_fixed_approval_slot() {
    use crate::motion::sign_protocol::Approval;
    let (mut members, _, wallet, psbt) = setup_threshold(3);
    for owner in [1usize, 2] {
        members[owner].fixed_publish_window(0, NOW).unwrap();
        let offers = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "owner binding", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    for seat in [1usize, 2] {
        absorb_events(&mut members[seat], &wallet, &proposal);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let (original, payload) = members[1].ledger.retained_artifacts(&txid).unwrap().into_iter().find_map(|a| {
        let opened = crate::envelope::open::open_seal(&members[1].stream, &members[1].identity.wallet_id, &a.seal_json).unwrap();
        matches!(&opened.payload, Payload::FixedSigning {body, ..} if Approval::decode(body).is_ok())
            .then_some((a.seal_json, opened.payload))
    }).unwrap();
    let count = |m: &Member| {
        m.ledger
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM fixed_inbox_slots WHERE author=1",
                [],
                |r| r.get::<_, u64>(0),
            )
            .unwrap()
    };
    let before = count(&members[2]);
    let windows = members[2].ledger.nonce_windows().unwrap();
    for _ in 0..3 {
        let m = &mut members[4];
        let forged = crate::envelope::build::build_wrap(
            &m.stream,
            &m.publisher,
            &m.seal,
            &payload,
            &m.identity.wallet_id,
            NOW,
            &mut m.runtime,
        )
        .unwrap();
        let publisher = m.publisher.public();
        let turn = absorb_at(
            &mut members[2],
            &wallet,
            &[(publisher, forged.event)],
            NOW,
            Some(NOW),
        );
        assert_eq!(turn.unopened.malformed, 1);
        assert_eq!(turn.committed_cursor, Some(NOW));
        assert_eq!(
            count(&members[2]),
            before,
            "a signed impersonation cannot take the real author's slot"
        );
    }
    // The size gate rejects the oversized copy. A small noncanonical copy
    // reaches the inner reader and is refused there. Neither reserves a slot.
    for padding in [33 * 1024, 32] {
        let padded = String::from_utf8(original.clone()).unwrap().replacen(
            '}',
            &format!(",\"padding\":\"{}\"}}", "p".repeat(padding)),
            1,
        );
        let forwarder = &mut members[4];
        assert!(crate::envelope::build::wrap_retained_seal(
            &forwarder.stream,
            &forwarder.publisher,
            &forwarder.identity.wallet_id,
            padded.as_bytes(),
            NOW,
            &mut forwarder.runtime
        )
        .is_err());
        // A modified peer can encrypt this without using the wallet's checked forwarding API.
        let encrypted = crate::envelope::build::encrypt(
            forwarder.stream.conversation(),
            padded.as_bytes(),
            &mut forwarder.runtime,
        )
        .unwrap();
        let malformed = crate::socket::event::mint(
            &forwarder.publisher,
            crate::ROUNDTABLE_KIND,
            "[]",
            &encrypted,
            NOW,
        )
        .unwrap();
        let publisher = forwarder.publisher.public();
        if padding > 1024 {
            let admitted = crate::socket::event::admit(
                &malformed.event,
                &crate::addressing::TableStream::participants(publisher, vec![publisher]).unwrap(),
                crate::socket::event::Window {
                    table_created: NOW - 3600,
                    backdate_margin: 7200,
                    now: NOW,
                },
            );
            assert!(matches!(
                admitted,
                Err(crate::socket::event::Rejected::Oversized)
            ));
        } else {
            let turn = absorb_at(
                &mut members[2],
                &wallet,
                &[(publisher, malformed.event)],
                NOW,
                Some(NOW),
            );
            assert_eq!(turn.unopened.malformed, 1);
            assert_eq!(turn.committed_cursor, Some(NOW));
        }
        assert_eq!(count(&members[2]), before);
    }

    let forwarder = &mut members[4];
    let genuine = crate::envelope::build::wrap_retained_seal(
        &forwarder.stream,
        &forwarder.publisher,
        &forwarder.identity.wallet_id,
        &original,
        NOW,
        &mut forwarder.runtime,
    )
    .unwrap();
    let publisher = forwarder.publisher.public();
    absorb_events(&mut members[2], &wallet, &[(publisher, genuine.event)]);
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    assert_eq!(count(&members[2]), before + 1);
    assert_eq!(members[2].ledger.nonce_windows().unwrap(), windows);
    assert!(members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    let review = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    assert!(members[2]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
}

#[test]
fn proposer_consent_uses_recorded_host_identity_during_marker_outage() {
    let marker = std::sync::Arc::new(crate::table::nonce_marker::MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    let (mut members, layouts, wallet, psbt) = setup();
    members[0].fixed_publish_window(1, NOW).unwrap(); // establishes this history's host identity
    members[1].fixed_publish_window(0, NOW).unwrap();
    let offers = members[1]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "waiting for host", NOW)
        .unwrap();
    let txid = review.txid();
    let expected = members[0]
        .ledger
        .nonce_windows()
        .unwrap()
        .host_installation
        .unwrap();
    marker.set_unavailable(true);
    assert!(matches!(
        members[0].commit_approval(&wallet, &Chain, &review, NOW),
        Err(SpendError::Signing)
    ));
    let auth = members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    assert!(!auth.recovered);
    assert_eq!(
        members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .proposer_host,
        Some(expected)
    );
    assert!(members[0]
        .ledger
        .fixed_proposer_for_payment(&txid, 0)
        .unwrap()
        .is_none());
    assert_eq!(
        members[0].frost_status(&txid).unwrap().state,
        "needs_unlock"
    );
    restart(&mut members[0], &layouts[0], "proposer-host-outage");
    marker.set_unavailable(false);
    members[0]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    let status = members[0].frost_status(&txid).unwrap();
    assert!(status.approved && status.signature_saved);
    assert_ne!(status.state, "needs_unlock");
    let after = members[0]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(after.review_commitment, auth.review_commitment);
    assert_eq!(after.incarnation, auth.incarnation);
}

#[test]
fn fixed_marker_unavailability_is_reported_as_local_attention() {
    let marker = std::sync::Arc::new(crate::table::nonce_marker::MemoryMarker::default());
    crate::table::nonce_marker::install_for_this_thread(marker.clone());
    let (mut members, layouts, wallet, psbt) = setup();
    members[1].fixed_publish_window(0, NOW).unwrap();
    let offers = members[1]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "marker status", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    assert!(!members[1].approval_saved_for_review(&review).unwrap());
    marker.set_unavailable(true);
    assert!(members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .is_err());
    let status = members[1].frost_status(&txid).unwrap();
    assert!(status.approved && !status.signature_saved);
    assert!(members[1].approval_saved_for_review(&review).unwrap());
    assert_eq!(status.state, "needs_unlock");
    let delivery = members[1]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(delivery.started, NOW);
    assert_eq!(
        delivery.expires,
        NOW + crate::store::signing_delivery::LIFETIME
    );
    assert!(members[1]
        .proposal_page(&crate::store::proposals::MotionPageRequest {
            filter: crate::store::proposals::MotionFilter::NeedsAttention,
            ..Default::default()
        })
        .unwrap()
        .items
        .iter()
        .any(|row| row.txid == txid));
    assert_eq!(members[1].proposal_counts().unwrap().needs_attention, 1);
    restart(&mut members[1], &layouts[1], "marker-wait-status");
    members[1]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    assert_eq!(
        members[1].frost_status(&txid).unwrap().state,
        "needs_unlock"
    );
    for reason in [
        "local_capacity",
        "local_evidence_unavailable",
        "public_evidence_unavailable",
    ] {
        members[1]
            .ledger
            .musig2_set_status(&txid, Some(reason))
            .unwrap();
        let status = members[1].frost_status(&txid).unwrap();
        assert_eq!(status.state, "resource_unavailable");
        assert!(status.approved && !status.signature_saved);
    }
    members[1].ledger.fixed_marker_wait(&txid, true).unwrap();
    marker.set_unavailable(false);
    members[1]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    members[1].progress_signing_pending(&wallet, NOW).unwrap();
    assert_eq!(members[1].frost_status(&txid).unwrap().state, "complete");
    assert_eq!(members[1].proposal_counts().unwrap().needs_attention, 0);
    assert!(members[1].ledger.musig2_status(&txid).unwrap().is_none());
    let after = members[1]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        (after.generation, after.started, after.expires),
        (delivery.generation, delivery.started, delivery.expires),
        "reopen and automatic signing must not renew a local delivery episode"
    );
}

#[test]
fn complete_first_change_proofs_survive_both_orders_in_one_batch() {
    let (mut members, _, wallet, psbt) = setup();
    let with_hint = with_change(&members, &psbt);
    let complete = complete_fixed(&mut members, &wallet, &with_hint);
    let txid = complete.unsigned_tx.compute_txid();
    let mut stripped = complete.clone();
    stripped.outputs[1] = Default::default();
    let mut events = Vec::new();
    for (author, copy) in [(2usize, stripped), (0, complete)] {
        let header = members[0].ledger.motion(&txid).unwrap().unwrap().header;
        let payload = members[0]
            .proposal_payload(&header, &copy.serialize())
            .unwrap();
        let sender = &mut members[author];
        let event = crate::envelope::build::build_wrap(
            &sender.stream,
            &sender.publisher,
            &sender.seal,
            &payload,
            &sender.identity.wallet_id,
            NOW,
            &mut sender.runtime,
        )
        .unwrap();
        events.push((sender.publisher.public(), event.event));
    }
    for reverse in [false, true] {
        let (mut readers, layouts, _, _) = setup();
        let mut batch = events.clone();
        if reverse {
            batch.reverse();
        }
        let turn = absorb_events(&mut readers[1], &wallet, &batch);
        assert_eq!(turn.refused, Default::default());
        let review = readers[1].review_motion(&wallet, &txid).unwrap();
        assert!(
            change_is_owned(&review),
            "all verified hints survive the catch-up batch"
        );
        assert!(readers[1]
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        restart(
            &mut readers[1],
            &layouts[1],
            &format!("batch-change-{reverse}"),
        );
        readers[1].ledger.fixed_project_completion(&txid).unwrap();
        assert!(change_is_owned(
            &readers[1].review_motion(&wallet, &txid).unwrap()
        ));
    }
}

#[test]
fn a_later_ready_session_resumes_checked_delivery_without_renewing_consent_or_deadline() {
    late_session_delivery(false, true);
}

#[test]
fn a_later_session_without_this_member_does_not_hold_delivery_open() {
    late_session_delivery(true, true);
}

#[test]
fn a_later_ready_session_invalidates_an_unfinished_read_without_extending_approval() {
    late_session_delivery(false, false);
}

fn late_session_delivery(exclude_local: bool, finish_read: bool) {
    use crate::store::signing_delivery::Record as Delivery;
    use std::collections::BTreeSet;
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    let txid = psbt.unsigned_tx.compute_txid();
    for proposer in [0usize, 1] {
        for owner in 0..5 {
            if owner == proposer || (exclude_local && proposer == 1 && owner == 0) {
                continue;
            }
            members[owner]
                .fixed_publish_window(proposer as u8, NOW)
                .unwrap();
            let offers = members[owner]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| (members[owner].publisher.public(), r.event_json))
                .collect::<Vec<_>>();
            absorb_events(&mut members[proposer], &wallet, &offers);
            members[proposer].fixed_promote_ready_offers(19).unwrap();
        }
        let review = members[proposer]
            .review_payment_at(&wallet, &psbt.serialize(), "late ready session", NOW)
            .unwrap();
        members[proposer]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
    }
    let peer = members[1]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| (members[1].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    let local = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .collect::<Vec<_>>();
    let mut originals = BTreeSet::new();
    for row in &local {
        let event: serde_json::Value = serde_json::from_slice(&row.event_json).unwrap();
        let opened = crate::envelope::open::open_wrap(
            &members[0].stream,
            &members[0].identity.wallet_id,
            event["content"].as_str().unwrap(),
        )
        .unwrap();
        originals.insert(opened.logical_id);
    }
    let routes = ((1u16 << members[0].relays.len()) - 1) as u8;
    let acknowledged = local
        .iter()
        .map(|r| (r.event_id, routes))
        .collect::<Vec<_>>();
    let published = local.iter().map(|r| r.event_id).collect::<Vec<_>>();
    members[0]
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            acknowledged: &acknowledged,
            published: &published,
            ..Default::default()
        })
        .unwrap();
    let outgoing = members[0]
        .ledger
        .signing_outgoing(
            &txid,
            members[0].seal.public(),
            members[0].relay_list_hash,
            routes,
            &originals,
        )
        .unwrap();
    assert!(outgoing.handed_off);
    let episode = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    // Model a committed post-send read of the history before the second root
    // arrives. These are the same controller records the courier persists.
    let observation = members[0].ledger.next_signing_observation().unwrap();
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Read {
            txid: txid.to_byte_array(),
            generation: episode.generation,
            at: NOW,
            until: (NOW + 60).min(episode.expires),
            outbound: outgoing.digest,
            observation,
            routes,
        })
        .unwrap();
    if finish_read {
        members[0]
            .ledger
            .record_signing_delivery(Delivery::Checked {
                txid: txid.to_byte_array(),
                generation: episode.generation,
                at: NOW,
                outbound: outgoing.digest,
                observation,
                processed: routes,
            })
            .unwrap();
    }
    let initial_deadline = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap()
        .deadline();
    assert_eq!(
        members[0].signing_delivery_deadline(NOW).unwrap(),
        if finish_read {
            None
        } else {
            Some(initial_deadline)
        }
    );
    let consent = members[0].ledger.exact_authorization(&txid).unwrap();
    let nonces = members[0].ledger.nonce_windows().unwrap();
    absorb_events(&mut members[0], &wallet, &peer);
    members[0]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    assert_eq!(
        members[0].ledger.nonce_windows().unwrap(),
        nonces,
        "intake cannot spend signing nonces"
    );
    assert_eq!(
        members[0].ledger.fixed_session_proposers(&txid).unwrap(),
        vec![0, 1]
    );
    if exclude_local {
        let sessions = members[0].fixed_held_sessions(&wallet, &txid).unwrap();
        let root = sessions.iter().find(|s| s.profile().proposer == 1).unwrap();
        assert!(root.manifest().groups.iter().all(|g| g.mask & 1 == 0));
        assert_eq!(
            members[0].signing_delivery_deadline(NOW).unwrap(),
            None,
            "a valid but unrelated group does not invent a local signing obligation"
        );
        members[0].ledger.checkpoint_journal_for_test().unwrap();
        restart(&mut members[0], &layouts[0], "unselected-late-root");
        assert_eq!(members[0].signing_delivery_deadline(NOW).unwrap(), None);
        assert_eq!(
            members[0].ledger.exact_authorization(&txid).unwrap(),
            consent
        );
        return;
    }
    let pending = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    let generation = pending.generation;
    absorb_events(&mut members[0], &wallet, &peer);
    members[0]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    assert_eq!(
        members[0].ledger.signing_delivery_episode(&txid).unwrap(),
        Some(pending)
    );
    members[0].ledger.checkpoint_journal_for_test().unwrap();
    restart(&mut members[0], &layouts[0], "late-ready-delivery");
    let eligible = members[0].signing_delivery_deadline(NOW).unwrap();
    assert_eq!(
        members[0]
            .signing_delivery_deadline(episode.expires)
            .unwrap(),
        None,
        "verified traffic cannot extend the original execution window"
    );
    // Prove this is runnable delegated work, not a guess based on an inbox row.
    for _ in 0..2 {
        members[0].ledger.musig2_chain_checked(txid, true);
        members[0].fixed_progress_pending(&wallet, NOW).unwrap();
    }
    assert!(members[0]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .acts
        .values()
        .any(|a| a.txid == txid.to_byte_array() && a.proposer == 1 && a.publication.is_some()));
    assert_eq!(
        members[0].ledger.exact_authorization(&txid).unwrap(),
        consent
    );
    let progressed = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        (progressed.generation, progressed.expires),
        (generation, episode.expires)
    );
    assert_eq!(
        progressed.phase,
        crate::store::signing_delivery::Phase::Sending,
        "newly saved originals cannot inherit the previous read fence"
    );
    assert_eq!(
        eligible,
        Some(if finish_read {
            episode.expires
        } else {
            initial_deadline
        }),
        "known runnable signing cannot disappear behind a read fence"
    );
}

/// Model the trusted transport reports for this member's complete saved originals.
fn checked_delivery_fixture(member: &mut Member, txid: &Txid, now: u64) -> u64 {
    use crate::store::signing_delivery::Record as Delivery;
    let rows = member
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(*txid))
        .collect::<Vec<_>>();
    let mut originals = std::collections::BTreeSet::new();
    for row in &rows {
        let event: serde_json::Value = serde_json::from_slice(&row.event_json).unwrap();
        let opened = crate::envelope::open::open_wrap(
            &member.stream,
            &member.identity.wallet_id,
            event["content"].as_str().unwrap(),
        )
        .unwrap();
        originals.insert(opened.logical_id);
    }
    let routes = ((1u16 << member.relays.len()) - 1) as u8;
    let acknowledged = rows
        .iter()
        .map(|r| (r.event_id, routes))
        .collect::<Vec<_>>();
    let published = rows.iter().map(|r| r.event_id).collect::<Vec<_>>();
    member
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            acknowledged: &acknowledged,
            published: &published,
            ..Default::default()
        })
        .unwrap();
    let outgoing = member
        .ledger
        .signing_outgoing(
            txid,
            member.seal.public(),
            member.relay_list_hash,
            routes,
            &originals,
        )
        .unwrap();
    assert!(outgoing.handed_off);
    let episode = member
        .ledger
        .signing_delivery_episode(txid)
        .unwrap()
        .unwrap();
    let observation = member.ledger.next_signing_observation().unwrap();
    member
        .ledger
        .record_signing_delivery(Delivery::Read {
            txid: txid.to_byte_array(),
            generation: episode.generation,
            at: now,
            until: (now + 60).min(episode.expires),
            outbound: outgoing.digest,
            observation,
            routes,
        })
        .unwrap();
    member
        .ledger
        .record_signing_delivery(Delivery::Checked {
            txid: txid.to_byte_array(),
            generation: episode.generation,
            at: now,
            outbound: outgoing.digest,
            observation,
            processed: routes,
        })
        .unwrap();
    episode.expires
}

#[test]
fn nonce_offer_rechecks_rotate_between_approved_payments_without_extending_either_window() {
    struct Coins(Vec<ResolvedInput>);
    impl WalletView for Coins {
        fn resolve(&self, point: &OutPoint) -> Option<ResolvedInput> {
            self.0.iter().find(|coin| coin.outpoint == *point).cloned()
        }
    }
    let (mut members, _, one, first) = setup_threshold(3);
    let mut second_coin = one.0.clone();
    second_coin.outpoint.txid = Txid::from_byte_array([231; 32]);
    let mut second = first.clone();
    second.unsigned_tx.input[0].previous_output = second_coin.outpoint;
    let wallet = Coins(vec![one.0, second_coin]);
    for owner in 1..5 {
        members[owner].fixed_publish_window(0, NOW).unwrap();
        let offers = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let mut saved = Vec::new();
    for psbt in [first, second] {
        let txid = psbt.unsigned_tx.compute_txid();
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "fair planning", NOW)
            .unwrap();
        members[0]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let root = members[0]
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| (members[0].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[1], &wallet, &root);
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        let review = members[1].review_motion(&wallet, &txid).unwrap();
        members[1]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        let until = checked_delivery_fixture(&mut members[1], &txid, NOW);
        saved.push((
            txid,
            until,
            members[1].ledger.exact_authorization(&txid).unwrap(),
        ));
    }
    assert_eq!(members[1].signing_delivery_deadline(NOW).unwrap(), None);
    let nonces = members[1].ledger.nonce_windows().unwrap();
    let queued = |m: &Member| -> Vec<Vec<u8>> {
        let mut q = m
            .ledger
            .connection()
            .prepare("SELECT txid FROM proposal_state WHERE fixed_planning_due=1 ORDER BY txid")
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    };
    let offer = |m: &mut [Member]| {
        let id = m[2].fixed_publish_window(1, NOW).unwrap();
        let events = m[2]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .filter(|r| m[2].ledger.fixed_offer_window(&r.event_id).unwrap() == Some(id))
            .map(|r| (m[2].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut m[1], &wallet, &events);
        m[1].fixed_promote_ready_offers(19).unwrap();
        events
    };
    let first_offer = offer(&mut members);
    assert_eq!(queued(&members[1]).len(), 2);
    for (txid, _, _) in &saved {
        members[1].ledger.musig2_chain_checked(*txid, true);
    }
    members[1].fixed_progress_pending(&wallet, NOW).unwrap();
    let after_first = queued(&members[1]);
    assert_eq!(after_first.len(), 1);
    offer(&mut members); // A new valid offer must not reset the fair work cursor.
    assert_eq!(queued(&members[1]).len(), 2);
    members[1].fixed_progress_pending(&wallet, NOW).unwrap();
    let after_second = queued(&members[1]);
    assert_eq!(after_second.len(), 1);
    assert_ne!(
        after_first, after_second,
        "new valid traffic cannot keep the same payment first"
    );
    members[1].fixed_progress_pending(&wallet, NOW).unwrap();
    assert!(queued(&members[1]).is_empty());
    absorb_events(&mut members[1], &wallet, &first_offer);
    members[1].fixed_promote_ready_offers(19).unwrap();
    assert!(
        queued(&members[1]).is_empty(),
        "replayed offers do not recreate planning work"
    );
    assert_eq!(members[1].signing_delivery_deadline(NOW).unwrap(), None);
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), nonces);
    for (txid, until, consent) in saved {
        assert_eq!(
            members[1].ledger.exact_authorization(&txid).unwrap(),
            consent
        );
        assert_eq!(
            members[1]
                .ledger
                .signing_delivery_episode(&txid)
                .unwrap()
                .unwrap()
                .expires,
            until
        );
    }
    offer(&mut members);
    assert_eq!(
        members[1].signing_delivery_deadline(NOW + 901).unwrap(),
        None
    );
}

/// FR15 through the real intake. Seat 2 supplies proposer 0 with eight windows
/// over time; proposer 0 keeps the newest four. Seat 1 then forwards seat 2's
/// exact original seals for the first four. They are authentic, so the pump
/// admits them to the fixed inbox, but they must not displace seat 2's current
/// offers or take its pending places.
#[test]
#[allow(clippy::needless_range_loop)]
fn fr15_forwarded_original_offers_do_not_displace_current_ones_through_the_real_intake() {
    let (mut members, _, wallet, _) = setup();
    let owner = members[2].publisher.public();
    let mut rounds: Vec<Vec<([u8; 16], Vec<u8>)>> = vec![Vec::new(), Vec::new()];
    let mut at = NOW;
    for round in 0..2 {
        for _ in 0..4 {
            let window = members[2].fixed_publish_window(0, NOW).unwrap();
            let seal = members[2]
                .ledger
                .fixed_own_offer(window)
                .unwrap()
                .unwrap()
                .1;
            let event = members[2]
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .find(|r| {
                    members[2].ledger.fixed_offer_window(&r.event_id).unwrap() == Some(window)
                })
                .unwrap()
                .event_json;
            at += 1;
            absorb_at(&mut members[0], &wallet, &[(owner, event)], at, None);
            while members[0].fixed_promote_ready_offers(19).unwrap().is_some() {}
            rounds[round].push((window, seal));
        }
    }
    let held = |m: &Member| {
        m.ledger
            .fixed_held_offers()
            .unwrap()
            .into_iter()
            .filter(|(seat, _, _)| *seat == 2)
            .map(|(_, offer, _)| offer.descriptor.id())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let current = rounds[1]
        .iter()
        .map(|(w, _)| *w)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        held(&members[0]),
        current,
        "fixture: proposer 0 keeps seat 2's four newest offers"
    );

    for (_, seal) in &rounds[0] {
        at += 1;
        let forwarder = &mut members[1];
        let minted = crate::envelope::build::wrap_retained_seal(
            &forwarder.stream,
            &forwarder.publisher,
            &forwarder.identity.wallet_id,
            seal,
            at,
            &mut forwarder.runtime,
        )
        .unwrap();
        let publisher = forwarder.publisher.public();
        let turn = absorb_at(
            &mut members[0],
            &wallet,
            &[(publisher, minted.event)],
            at,
            None,
        );
        assert_eq!(
            (turn.unopened.forged, turn.unopened.malformed),
            (0, 0),
            "a forwarded original is authentic"
        );
        assert_eq!(
            turn.refused.stale_offer, 1,
            "an older offer than every kept one is refused on arrival"
        );
        while members[0].fixed_promote_ready_offers(19).unwrap().is_some() {}
    }
    assert_eq!(
        held(&members[0]),
        current,
        "FR15: forwarded original offers displaced seat 2's current offers"
    );
    let pending: usize = members[0]
        .ledger
        .connection()
        .query_row(
            "SELECT COUNT(*) FROM fixed_inbox_slots WHERE author=2 AND kind=3 AND state=0",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(pending, 0, "no forwarded copy waits in seat 2's queue");
}

/// S4, checked 28 September 2026. Fixed-session manifests, approvals and
/// offers never look up a coin in the pump. They are read at once and wait in
/// the durable fixed inbox, so an unknown coin cannot hold the reading
/// position; the manifest is admitted locally once the wallet knows the coin.
#[test]
fn s4_fixed_session_objects_with_an_unknown_coin_never_hold_the_reading_position() {
    let (mut members, _, wallet, psbt) = setup();
    members[2].fixed_publish_window(0, NOW).unwrap();
    let offers = members[2]
        .ledger
        .owed_nonce_windows()
        .unwrap()
        .into_iter()
        .map(|r| (members[2].publisher.public(), r.event_json))
        .collect::<Vec<_>>();
    absorb_events(&mut members[0], &wallet, &offers);
    members[0].fixed_promote_ready_offers(19).unwrap();
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "unsynced", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let ids = members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
        .map(|r| r.event_id)
        .collect::<Vec<_>>();
    let events = payment_events(&members[0], txid);
    assert!(!events.is_empty());
    let unsynced = CrashWallet(vec![]);
    let turn = absorb_at(&mut members[1], &unsynced, &events, NOW, Some(NOW));
    assert_eq!(
        turn.refused.unknown_input, 0,
        "the pump never resolves coins for fixed objects"
    );
    assert_eq!(
        turn.committed_cursor,
        Some(NOW),
        "no fixed object holds the reading position"
    );
    assert!(
        ids.iter().all(|id| turn.handled.contains(id)),
        "every message is read at once"
    );
    for _ in 0..4 {
        members[1]
            .fixed_test_finish_public_inbox(&unsynced, NOW)
            .unwrap();
    }
    assert!(members[1].ledger.motion(&txid).unwrap().is_none());
    for _ in 0..4 {
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    assert!(
        members[1].ledger.motion(&txid).unwrap().is_some(),
        "admitted locally once the coin is known"
    );
}

// ---------------------------------------------------------------------------
// Shared helpers for the tests below (names checked unused in this file).
// ---------------------------------------------------------------------------

/// Each owner publishes one new window for `proposer`; the proposer reads and
/// promotes exactly that offer (the supply step of complete_fixed, :236-240).
fn supply_proposer(
    members: &mut [Member],
    proposer: usize,
    owners: &[usize],
    wallet: &impl WalletView,
) {
    for &owner in owners {
        let window = members[owner]
            .fixed_publish_window(proposer as u8, NOW)
            .unwrap();
        let offers = members[owner]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .filter(|r| {
                members[owner]
                    .ledger
                    .fixed_offer_window(&r.event_id)
                    .unwrap()
                    == Some(window)
            })
            .map(|r| (members[owner].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        assert_eq!(offers.len(), 1, "one owed offer per new window");
        absorb_events(&mut members[proposer], wallet, &offers);
        members[proposer].fixed_promote_ready_offers(19).unwrap();
    }
}

/// `member`'s own seal on `body` for `txid`, published under its own key, as
/// its device would (frost_relay_tests.rs `fixed_flood::sealed_by`, build.rs:50).
fn proposer_sealed(
    member: &mut Member,
    txid: Txid,
    body: Vec<u8>,
) -> (bitcoin::secp256k1::XOnlyPublicKey, Vec<u8>) {
    let payload = Payload::FixedSigning {
        wallet_id: member.identity.wallet_id,
        unsigned_txid: txid,
        body,
    };
    let event = crate::envelope::build::build_wrap(
        &member.stream,
        &member.publisher,
        &member.seal,
        &payload,
        &member.identity.wallet_id,
        NOW,
        &mut member.runtime,
    )
    .unwrap()
    .event;
    (member.publisher.public(), event)
}

/// Run the fixed inbox (one object per call, fixed_session.rs:451-523) until no
/// complete manifest or approval for `txids` waits, within a small bound.
fn drain_inbox(member: &mut Member, wallet: &impl WalletView, txids: &[Txid]) {
    for _ in 0..8 {
        if txids
            .iter()
            .all(|txid| !member.ledger.signing_reduction_pending(txid).unwrap())
        {
            return;
        }
        member.fixed_test_finish_public_inbox(wallet, NOW).unwrap();
    }
}

/// Every configured relay acknowledges and takes each of `member`'s owed wraps
/// for `txid`, recorded as the courier records it (the S15 fixture, :2627-2630).
fn ack_all_relays(member: &mut Member, txid: &Txid) {
    let routes = ((1u16 << member.relays.len()) - 1) as u8;
    let ids = member
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(*txid))
        .map(|r| r.event_id)
        .collect::<Vec<_>>();
    let acknowledged = ids.iter().map(|id| (*id, routes)).collect::<Vec<_>>();
    member
        .ledger
        .commit_inbound(crate::store::orderings::CommitBatch {
            acknowledged: &acknowledged,
            published: &ids,
            ..Default::default()
        })
        .unwrap();
}

/// The exact originals `payment_delivery` measures for this member: every
/// complete retained publication of its saved fixed work
/// (signing_delivery.rs:97-150, signing_delivery_store.rs:327-360).
fn delivery_set(member: &Member, txid: &Txid) -> std::collections::BTreeSet<[u8; 32]> {
    let refs = member
        .ledger
        .fixed_delivery_publications(txid)
        .unwrap()
        .expect("every saved result has retained its publication");
    let mut seals = Vec::new();
    for (reference, multipart) in refs {
        let bytes = member.ledger.fixed_read(&reference).unwrap();
        if multipart {
            seals.extend(crate::table::fixed_proposing::decode_originals(&bytes).unwrap());
        } else {
            seals.push(bytes);
        }
    }
    seals
        .iter()
        .map(|seal| {
            crate::envelope::open::open_seal(&member.stream, &member.identity.wallet_id, seal)
                .unwrap()
                .logical_id
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Conflicting second manifest.
// ---------------------------------------------------------------------------

/// Plan §3.2 "conflicting second manifest". Seat 1 approved proposer 0's
/// manifest. The same proposer then sends a second manifest for the same
/// payment: genuinely signed and valid on its own, but a different allocation
/// that names the very nonce entries seat 1 already signed with, under a fresh
/// proposer nonce. Seat 1 reviews it as changed and keeps it waiting: no new
/// act, no nonce entry claimed again, consent and review unchanged. The first
/// manifest still completes on seat 1, seat 2 and the proposer.
#[test]
fn a_conflicting_second_manifest_after_approval_is_reviewed_as_changed_and_the_first_still_completes(
) {
    use crate::motion::{
        sign_protocol::Fragment,
        signing_context::Secret,
        signing_layout::{Group as LayoutGroup, NonceRef},
    };
    let (mut members, _, wallet, psbt) = setup_threshold(3);
    supply_proposer(&mut members, 0, &[1, 2, 3, 4], &wallet);
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "conflicting manifest", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    let first = members[0]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .expect("the proposer's own manifest");

    // Seat 1 approves the first manifest. 3-of-5: it does not complete yet.
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let approved = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &approved, NOW)
        .unwrap();
    assert!(
        members[1]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_none(),
        "fixture: one approval of two needed"
    );

    // The same proposer's second manifest for the same proposal: only group
    // {0,1,2}, over exactly the entries the first manifest gave seats 1 and 2
    // in that group.
    let m = first.manifest();
    let group = m
        .groups
        .iter()
        .find(|g| g.mask == 0b00111)
        .expect("fixture: the first manifest has group {0,1,2}");
    let named = group.inputs[0].others.clone();
    assert_eq!(named.len(), 2, "fixture: seats 1 and 2 in that group");
    let offers = named
        .iter()
        .map(|r| m.offers[usize::from(r.offer)].clone())
        .collect::<Vec<_>>();
    let layout = vec![LayoutGroup {
        mask: 0b00111,
        inputs: vec![vec![
            NonceRef {
                offer: 0,
                index: named[0].index,
            },
            NonceRef {
                offer: 1,
                index: named[1].index,
            },
        ]],
    }];
    let second = {
        let p = &mut members[0];
        let context = p.fixed_context(&wallet, &m.proposal.psbt, 0).unwrap();
        context
            .propose(
                m.proposal.clone(),
                offers
                    .into_iter()
                    .map(|o| o.legacy_offer().unwrap().clone())
                    .collect(),
                layout,
                Secret::Frost(p.frost_share.as_deref().unwrap()),
                &mut p.runtime,
            )
            .unwrap()
    };
    assert_ne!(second.id(), first.id(), "a different manifest");
    assert_eq!(
        second.manifest().proposal,
        m.proposal,
        "for the same payment, stamp and note"
    );
    let bytes = second.manifest().encode().unwrap();
    let mut events = Vec::new();
    for fragment in Fragment::split(0, &bytes).unwrap() {
        events.push(proposer_sealed(
            &mut members[0],
            txid,
            fragment.encode().unwrap(),
        ));
    }

    let windows = members[1].ledger.nonce_windows().unwrap();
    let acts = members[1].ledger.fixed_test_journal().fixed_acts;
    let consent = members[1].ledger.exact_authorization(&txid).unwrap();
    let session = members[1].ledger.fixed_session_manifest(&txid, 0).unwrap();
    assert!(
        session.is_some(),
        "fixture: the first manifest is seat 1's session for proposer 0"
    );

    // Authentic, so it is read and kept.
    let turn = absorb_events(&mut members[1], &wallet, &events);
    assert_eq!(turn.refused, Default::default());
    assert_eq!(
        (turn.unopened.forged, turn.unopened.malformed),
        (0, 0),
        "the proposer's own genuine manifest"
    );
    for _ in 0..2 {
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }

    // It is reviewed as changed and deferred (fixed_session.rs:283-286, :518).
    let waiting = members[1].ledger.fixed_ready_objects(19, 20).unwrap();
    assert_eq!(waiting.len(), 1, "the second manifest waits in the inbox");
    assert_eq!(
        members[1]
            .ledger
            .fixed_read_object(waiting[0])
            .unwrap()
            .body,
        bytes
    );
    assert_eq!(
        members[1].fixed_admit_manifest(&wallet, waiting[0], NOW),
        Err(SpendError::ReviewChanged)
    );

    // Nothing seat 1 holds or promised moves.
    assert_eq!(
        members[1].ledger.fixed_session_manifest(&txid, 0).unwrap(),
        session
    );
    assert_eq!(
        members[1]
            .fixed_held_sessions(&wallet, &txid)
            .unwrap()
            .iter()
            .map(|s| s.id())
            .collect::<Vec<_>>(),
        vec![first.id()],
        "only the first manifest is a session"
    );
    assert_eq!(
        members[1].ledger.fixed_test_journal().fixed_acts,
        acts,
        "no new act"
    );
    assert_eq!(
        members[1].ledger.nonce_windows().unwrap(),
        windows,
        "no entry claimed again"
    );
    assert_eq!(
        members[1].ledger.exact_authorization(&txid).unwrap(),
        consent
    );
    assert!(members[1]
        .review_motion(&wallet, &txid)
        .unwrap()
        .same_immutable(&approved));

    // The first manifest still completes. Seat 2 approves it with seat 1's
    // contribution in hand and finishes it.
    let from1 = own_approval_events(&mut members[1], &txid);
    absorb_events(&mut members[2], &wallet, &proposal);
    absorb_events(&mut members[2], &wallet, &from1);
    drain_inbox(&mut members[2], &wallet, &[txid]);
    let review2 = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review2, NOW)
        .unwrap();
    assert!(members[2]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let from2 = own_approval_events(&mut members[2], &txid);
    // Seat 1, which still holds the conflicting manifest, finishes it too.
    absorb_events(&mut members[1], &wallet, &from2);
    for _ in 0..3 {
        members[1]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        if members[1]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
        {
            break;
        }
    }
    // And so does the proposer.
    absorb_events(&mut members[0], &wallet, &from1);
    absorb_events(&mut members[0], &wallet, &from2);
    for _ in 0..3 {
        members[0]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        if members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
        {
            break;
        }
    }
    for seat in [0usize, 1, 2] {
        assert!(
            members[seat]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            "the first manifest completes on seat {seat}"
        );
        let stored = members[seat].ledger.motion(&txid).unwrap().unwrap();
        let held = members[seat]
            .frost_hold(&wallet, &stored.psbt, &txid)
            .unwrap();
        assert!(held.complete(), "seat {seat}");
        held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
            .unwrap();
    }
}

// ---------------------------------------------------------------------------
// 2. Two payments sharing one window, approved in reverse order.
// ---------------------------------------------------------------------------

/// Plan §3.2 "two payments sharing one window", approved in reverse order at
/// member level. Proposer 0 allocates payments A then B from the same four
/// owner windows, so A holds each owner's lower entries (nonce_selection.rs:77-99).
/// Seat 1 approves B first and A second; seat 2 approves in proposal order.
/// Both payments complete on every signer. On each approver's one window the
/// two payments' claims are disjoint, cover exactly the used entries, and are
/// recorded in the order the member approved.
#[test]
fn two_payments_sharing_one_window_approved_in_reverse_order_both_complete_without_reusing_an_entry(
) {
    let (mut members, _, one, first) = setup_threshold(3);
    let mut coin = one.0.clone();
    coin.outpoint.txid = Txid::from_byte_array([0xe7; 32]);
    let mut second = first.clone();
    second.unsigned_tx.input[0].previous_output = coin.outpoint;
    let wallet = CrashWallet(vec![one.0.clone(), coin]);
    supply_proposer(&mut members, 0, &[1, 2, 3, 4], &wallet);
    let mut roots = Vec::new();
    for psbt in [&first, &second] {
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "one window, two payments", NOW)
            .unwrap();
        members[0]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        roots.push((review.txid(), payment_events(&members[0], review.txid())));
    }
    let (a, b) = (roots[0].0, roots[1].0);
    let events = roots
        .iter()
        .flat_map(|(_, e)| e.clone())
        .collect::<Vec<_>>();

    // Seat 1 reads both manifests, then approves B before A.
    absorb_events(&mut members[1], &wallet, &events);
    drain_inbox(&mut members[1], &wallet, &[a, b]);
    let id_a = members[1]
        .fixed_held_session(&wallet, &a)
        .unwrap()
        .unwrap()
        .id();
    let id_b = members[1]
        .fixed_held_session(&wallet, &b)
        .unwrap()
        .unwrap()
        .id();
    for txid in [b, a] {
        let review = members[1].review_motion(&wallet, &txid).unwrap();
        members[1]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
    }
    let mut from1 = own_approval_events(&mut members[1], &a);
    from1.extend(own_approval_events(&mut members[1], &b));

    // Seat 2 reads both manifests and seat 1's approvals, approves A then B;
    // each approval completes its payment there (group {0,1,2}).
    absorb_events(&mut members[2], &wallet, &events);
    absorb_events(&mut members[2], &wallet, &from1);
    drain_inbox(&mut members[2], &wallet, &[a, b]);
    for txid in [a, b] {
        let review = members[2].review_motion(&wallet, &txid).unwrap();
        members[2]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
        assert!(
            members[2]
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            "seat 2 completes {txid}"
        );
    }
    let mut from2 = own_approval_events(&mut members[2], &a);
    from2.extend(own_approval_events(&mut members[2], &b));

    // Seat 1 and the proposer finish both from the approvals they read.
    absorb_events(&mut members[1], &wallet, &from2);
    drain_inbox(&mut members[1], &wallet, &[a, b]);
    absorb_events(&mut members[0], &wallet, &from1);
    absorb_events(&mut members[0], &wallet, &from2);
    drain_inbox(&mut members[0], &wallet, &[a, b]);
    for seat in [0usize, 1, 2] {
        for txid in [a, b] {
            assert!(
                members[seat]
                    .ledger
                    .fixed_payment(&txid)
                    .unwrap()
                    .unwrap()
                    .completion
                    .is_some(),
                "{txid} completes on seat {seat}"
            );
            let stored = members[seat].ledger.motion(&txid).unwrap().unwrap();
            let held = members[seat]
                .frost_hold(&wallet, &stored.psbt, &txid)
                .unwrap();
            assert!(held.complete());
            held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
                .unwrap();
        }
    }

    // No entry is used twice.
    for (seat, claimed_first) in [(1usize, id_b), (2, id_a)] {
        let windows = members[seat].ledger.nonce_windows().unwrap();
        let shared = windows
            .windows
            .values()
            .filter(|w| w.descriptor.scope.proposer == 0)
            .collect::<Vec<_>>();
        assert_eq!(
            shared.len(),
            1,
            "seat {seat}: one window served both payments"
        );
        let w = shared[0];
        let mask = |manifest: [u8; 32]| {
            w.claims
                .iter()
                .filter(|c| c.owner == manifest)
                .fold(0u32, |m, c| m | c.mask)
        };
        let (ma, mb) = (mask(id_a), mask(id_b));
        assert_eq!(
            (ma.count_ones(), mb.count_ones()),
            (3, 3),
            "seat {seat}: one entry per group it is in, for each payment"
        );
        assert_eq!(
            ma & mb,
            0,
            "seat {seat}: an entry was used for both payments"
        );
        assert_eq!(w.used(), ma | mb, "seat {seat}: nothing else was used");
        assert!(
            mb.trailing_zeros() >= 32 - ma.leading_zeros(),
            "seat {seat}: B holds the entries allocated after A's"
        );
        assert_eq!(
            w.claims.first().map(|c| c.owner),
            Some(claimed_first),
            "seat {seat}: claims are recorded in approval order"
        );
    }
}

// ---------------------------------------------------------------------------
// 3a. 3-of-5 supply: 96 fresh pairs per proposer, bounded, refilled per proposer.
// (The delivery half, handoff before idle, is in frost_relay_tests.additions.)
// ---------------------------------------------------------------------------


// ---------------------------------------------------------------------------
// 4. One mutated fragment inside a genuine multi-fragment manifest.
// ---------------------------------------------------------------------------

/// Plan §3.2 "one mutated fragment at member level". The largest payment's
/// manifest spans more than one 16 KiB fragment when both owners supplied the
/// proposer. The proposer's own keys seal a copy of its last fragment with one
/// byte changed; seat 2 reads it with the genuine earlier fragments. Every part
/// is authentic, so every part is read; the assembled body fails its object
/// digest (sign_protocol.rs:675-677) and the whole object is dropped
/// (fixed_session.rs:460-465). Nothing is created and no nonce is used.
///
/// The genuine manifest still completes, but see REVIEW: the genuine earlier
/// parts went with the dropped object and their outer envelopes are already
/// read, so the correct last fragment alone does not complete it. Fresh
/// envelopes of the proposer's original seals (a forwarder here; republication
/// in production) do.
#[test]
fn one_mutated_fragment_in_a_genuine_manifest_creates_nothing_and_the_genuine_manifest_still_completes(
) {
    use crate::motion::sign_protocol::Fragment;
    let (mut members, _, _, psbt) = setup();
    let (largest, wallet) = largest_payment(&members, &psbt);
    supply_proposer(&mut members, 0, &[1, 2], &wallet);
    let review = members[0]
        .review_payment_at(&wallet, &largest.serialize(), "one bad part", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposer = members[0].publisher.public();

    // The proposer's genuine originals: every fragment, its outer event, its seal.
    let mut parts = Vec::new();
    for row in members[0]
        .ledger
        .owed()
        .unwrap()
        .into_iter()
        .filter(|r| r.txid == Some(txid))
    {
        let outer: serde_json::Value = serde_json::from_slice(&row.event_json).unwrap();
        let opened = crate::envelope::open::open_wrap(
            &members[0].stream,
            &members[0].identity.wallet_id,
            outer["content"].as_str().unwrap(),
        )
        .unwrap();
        if let Payload::FixedSigning { body, .. } = &opened.payload {
            if body.get(1) == Some(&2) {
                parts.push((
                    Fragment::decode(body).unwrap(),
                    row.event_json.clone(),
                    opened.seal_json.clone(),
                ));
            }
        }
    }
    parts.sort_by_key(|(fragment, _, _)| fragment.index);
    assert!(
        parts.len() >= 2,
        "fixture: the manifest spans {} fragments",
        parts.len()
    );
    let last = parts.len() - 1;
    let mut mutated = parts[last].0.clone();
    let middle = mutated.bytes.len() / 2;
    mutated.bytes[middle] ^= 0x01;
    let bad = proposer_sealed(&mut members[0], txid, mutated.encode().unwrap());

    // Seat 2 reads the genuine earlier fragments and the mutated last one.
    let windows = members[2].ledger.nonce_windows().unwrap();
    let mut delivered = parts[..last]
        .iter()
        .map(|(_, event, _)| (proposer, event.clone()))
        .collect::<Vec<_>>();
    delivered.push(bad);
    let turn = absorb_events(&mut members[2], &wallet, &delivered);
    assert_eq!(turn.refused, Default::default());
    assert_eq!(
        (turn.unopened.forged, turn.unopened.malformed),
        (0, 0),
        "every part is authentic and well formed"
    );
    let count = |m: &Member, sql: &str| -> i64 {
        m.ledger
            .connection()
            .query_row(sql, [txid.to_byte_array().as_slice()], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(
        count(
            &members[2],
            "SELECT COUNT(*) FROM fixed_inbox_parts p JOIN fixed_inbox_slots s ON s.slot=p.slot
             WHERE s.txid=?1 AND s.kind=2"
        ) as usize,
        parts.len(),
        "every part was read and kept until assembly"
    );
    for _ in 0..3 {
        members[2]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }

    // Nothing is created from it.
    assert_eq!(
        count(
            &members[2],
            "SELECT COUNT(*) FROM fixed_inbox_slots WHERE txid=?1 AND kind=2"
        ),
        0,
        "the assembled body failed its object digest and was dropped whole"
    );
    assert!(!members[2].ledger.signing_reduction_pending(&txid).unwrap());
    assert!(members[2].ledger.motion(&txid).unwrap().is_none());
    assert!(members[2].review_motion(&wallet, &txid).is_err());
    assert!(members[2]
        .ledger
        .fixed_session_proposers(&txid)
        .unwrap()
        .is_empty());
    assert!(members[2]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert!(members[2]
        .ledger
        .fixed_test_journal()
        .fixed_acts
        .acts
        .is_empty());
    assert_eq!(
        members[2].ledger.nonce_windows().unwrap(),
        windows,
        "no nonce is used"
    );

    // The correct last fragment arrives, from the proposer's own original.
    let turn = absorb_events(
        &mut members[2],
        &wallet,
        &[(proposer, parts[last].1.clone())],
    );
    assert_eq!(turn.refused, Default::default());
    // REVIEW: the genuine earlier parts were dropped with the bad body, and the
    // same outer envelopes are already read (pump.rs:390-394), so they are not
    // read again and the correct fragment alone completes nothing.
    let again = parts[..last]
        .iter()
        .map(|(_, event, _)| (proposer, event.clone()))
        .collect::<Vec<_>>();
    let turn = absorb_events(&mut members[2], &wallet, &again);
    assert_eq!(
        turn.redelivered,
        again.len(),
        "the same envelopes were already read"
    );
    members[2]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    assert!(
        members[2].ledger.motion(&txid).unwrap().is_none(),
        "an incomplete body yields nothing"
    );

    // Fresh envelopes of the proposer's exact original seals (forwarded by seat 1).
    let forwarded = parts[..last]
        .iter()
        .map(|(_, _, seal)| {
            let f = &mut members[1];
            let minted = crate::envelope::build::wrap_retained_seal(
                &f.stream,
                &f.publisher,
                &f.identity.wallet_id,
                seal,
                NOW,
                &mut f.runtime,
            )
            .unwrap();
            (f.publisher.public(), minted.event)
        })
        .collect::<Vec<_>>();
    let turn = absorb_events(&mut members[2], &wallet, &forwarded);
    assert_eq!(turn.refused, Default::default());
    assert_eq!((turn.unopened.forged, turn.unopened.malformed), (0, 0));
    for _ in 0..3 {
        members[2]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
        if members[2].ledger.motion(&txid).unwrap().is_some() {
            break;
        }
    }
    let received = members[2]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .expect("the genuine manifest is admitted");
    let sent = members[0]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    assert_eq!(received.id(), sent.id(), "exactly the proposer's manifest");
    assert_eq!(
        members[2].ledger.nonce_windows().unwrap(),
        windows,
        "admission spends no nonce"
    );

    // Seat 2 approves it; its group {0,2} completes the payment.
    let review = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    assert!(members[2]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let stored = members[2].ledger.motion(&txid).unwrap().unwrap();
    let held = members[2].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
    assert!(held.complete());
    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
}

// ---------------------------------------------------------------------------
// 5. The 32-hint planning cap (smallest honest variant; see NOTES.md).
// ---------------------------------------------------------------------------

/// Plan §3.2 delivery edge "the 32-hint planning cap". A newly promoted offer
/// marks planning work for this device's approved, still unplanned payments
/// (fixed_inbox.rs:531-558, `LIMIT 33` with the MAX_PAYMENTS guard). A 33rd
/// approved payment is not reachable: each active payment's storage promise
/// refuses the next one first (musig2_spend.rs:1102-1104). So the proposer
/// approves without supply until refused; then every held approval, and only
/// those, is marked; the refused one is not; promotion and the eligibility
/// query do not error; a second offer marks nothing twice; and the ordinary
/// planner then examines one marked payment per turn and plans each once.
#[test]
fn planning_hints_mark_every_held_approval_never_the_refused_one_and_stay_under_the_cap() {
    use std::collections::BTreeSet;
    let (mut members, _, base_wallet, base) = setup_quorum(2, 2);
    let mut held = Vec::new();
    let mut refused = None;
    for index in 0..=32u16 {
        let (wallet, psbt) = on_coin(&base_wallet, &base, index);
        let review = members[0]
            .review_payment_at(&wallet, &psbt.serialize(), "planning cap", NOW)
            .unwrap();
        let txid = review.txid();
        let approved = members[0].commit_approval(&wallet, &Chain, &review, NOW);
        match approved {
            Ok(receipt) => {
                assert_eq!(receipt.signatures, 0, "payment {index}: no supply yet");
                assert_eq!(
                    members[0].frost_status(&txid).unwrap().state,
                    "waiting_for_nonces"
                );
                held.push((txid, wallet.0));
            }
            Err(SpendError::Store(LedgerError::Capacity)) => {
                refused = Some((txid, wallet.0));
                break;
            }
            Err(error) => panic!("payment {index}: {error:?}"),
        }
    }
    let (refused, refused_coin) =
        refused.expect("a device never holds 33 approved unfinished payments");
    assert!(
        held.len() >= 2 && held.len() <= crate::store::fixed_capacity::MAX_PAYMENTS,
        "held {} before refusing",
        held.len()
    );
    eprintln!(
        "planning cap: {} approved payments held before the next was refused",
        held.len()
    );
    assert!(members[0]
        .ledger
        .exact_authorization(&refused)
        .unwrap()
        .is_none());

    let due = |m: &Member| -> BTreeSet<Vec<u8>> {
        let mut q = m
            .ledger
            .connection()
            .prepare("SELECT txid FROM proposal_state WHERE fixed_planning_due=1")
            .unwrap();
        q.query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<BTreeSet<Vec<u8>>, _>>()
            .unwrap()
    };
    assert!(
        due(&members[0]).is_empty(),
        "approval alone marks no planning work"
    );

    // One new window from seat 1 for proposer 0, read and promoted. Returns how
    // many offers intake refused as full, and whose offer was promoted.
    let offer = |members: &mut [Member]| {
        let window = members[1].fixed_publish_window(0, NOW).unwrap();
        let events = members[1]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .filter(|r| members[1].ledger.fixed_offer_window(&r.event_id).unwrap() == Some(window))
            .map(|r| (members[1].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        let turn = absorb_events(&mut members[0], &base_wallet, &events);
        if turn.refused.pending_capacity != 0 {
            // A refused window holds nothing; retire it so seat 1's eight
            // windows per proposer last as many attempts as the loop needs.
            let scope = members[1].ledger.nonce_windows().unwrap().windows[&window]
                .descriptor
                .scope
                .clone();
            crate::table::nonce_windows::retire(
                &mut members[1].ledger,
                crate::table::nonce_marker::installed().unwrap().as_ref(),
                window,
                &scope,
            )
            .unwrap();
        }
        (
            turn.refused.pending_capacity,
            members[0].fixed_promote_ready_offers(19).unwrap(),
        )
    };
    // S19: the held approvals' storage promises fill the pool, so the nonce
    // offer every one of them needs is refused as full; none can be planned.
    assert_eq!(
        offer(&mut members),
        (1, None),
        "S19: a full pool refuses the offer the held approvals need"
    );
    assert!(due(&members[0]).is_empty());
    // Decision 2 is the way out: once a payment's delivery window is over,
    // this device may stop working on it, and the next signing turns return
    // its storage promise. Each unplanned approval promises about 5.3 MiB
    // while the store holds a few KB, so more than one stop is needed before
    // a peer's offer fits under the optional ceiling again (S19).
    let later = NOW + crate::store::signing_delivery::LIFETIME + 1;
    let all_coins = CrashWallet(held.iter().map(|(_, coin)| coin.clone()).collect());
    let mut stopped = Vec::new();
    let promoted = loop {
        let (txid, _) = held.remove(0);
        assert!(members[0].payment_work_stoppable(&txid, later).unwrap());
        members[0].stop_payment_work(&txid, later).unwrap();
        for _ in 0..held.len() + stopped.len() + 2 {
            members[0]
                .fixed_progress_pending(&all_coins, later)
                .unwrap();
        }
        assert!(!members[0]
            .ledger
            .fixed_closed_cleanup_pending(&txid)
            .unwrap());
        stopped.push(txid);
        match offer(&mut members) {
            (0, Some(author)) => break author,
            (1, None) => assert!(
                held.len() > 1,
                "stopping payments must eventually make room"
            ),
            other => panic!("unexpected intake after a stop: {other:?}"),
        }
    };
    assert_eq!(promoted, 1);
    eprintln!(
        "S19: {} payment(s) stopped before a peer's offer fit",
        stopped.len()
    );
    // The 128 MiB SQL pool holds 24 such approvals, and peer data must fit
    // under the 56 MiB optional ceiling, so 14 stops are needed (2657c0112).
    assert_eq!(
        stopped.len(),
        14,
        "S19: fourteen stops free enough of the pool for one offer"
    );
    for txid in &stopped {
        assert!(
            !due(&members[0]).contains(txid.to_byte_array().as_slice()),
            "a stopped payment is not planned"
        );
    }
    let expected = held
        .iter()
        .map(|(txid, _)| txid.to_byte_array().to_vec())
        .collect::<BTreeSet<_>>();
    let marked = due(&members[0]);
    assert_eq!(
        marked, expected,
        "every held approval, and only those, is marked"
    );
    assert!(
        !marked.contains(refused.to_byte_array().as_slice()),
        "the refused payment is not marked"
    );
    assert!(marked.len() <= crate::store::fixed_capacity::MAX_PAYMENTS);
    assert!(members[0].signing_delivery_deadline(NOW).unwrap().is_some());
    // A second offer marks nothing twice and trips no guard.
    assert_eq!(offer(&mut members), (0, Some(1)));
    assert_eq!(due(&members[0]), expected);

    // The ordinary planner examines one payment per turn (its fair cursor also
    // visits the refused payment, which has nothing to plan).
    let mut coins = held
        .iter()
        .map(|(_, coin)| coin.clone())
        .collect::<Vec<_>>();
    coins.push(refused_coin);
    let coins = CrashWallet(coins);
    for _ in 0..2 * (held.len() + 1) {
        if due(&members[0]).is_empty() {
            break;
        }
        members[0].fixed_progress_pending(&coins, NOW).unwrap();
    }
    assert!(
        due(&members[0]).is_empty(),
        "every marked payment was examined"
    );
    for (txid, _) in &held {
        assert!(
            members[0]
                .ledger
                .fixed_proposer_for_payment(txid, 0)
                .unwrap()
                .is_some_and(|p| p.manifest.is_some()),
            "{txid}: its own session is produced once supply exists"
        );
    }
    assert!(members[0]
        .ledger
        .fixed_proposer_for_payment(&refused, 0)
        .unwrap()
        .is_none());
    assert!(members[0]
        .ledger
        .exact_authorization(&refused)
        .unwrap()
        .is_none());
}

// ---------------------------------------------------------------------------
// 6. P20 projection items via payment_delivery.
// ---------------------------------------------------------------------------

/// Plan §3.2 delivery edge "the P20 projection items", on a real member (the
/// late-session flow of late_session_delivery, :2527-2614, with the transport
/// reports modelled as the S15 fixture does). Checked:
/// 1. exact Checking: only for a read of the current outgoing set, and only
///    inside that read's own time limit;
/// 2. new local material after Checked (this member's part of proposer 1's
///    later session) puts the episode back to Sending and the projection back
///    to Sharing, under a new outgoing digest, in the same window;
/// 3. a completed payment is reported apart from delivery: the episode moves
///    to Broadcasting and the projection is never Checked/Checking;
/// 4. reopening the store leaves the projection unchanged.
#[test]
fn p20_payment_delivery_is_exact_resets_on_new_material_keeps_completion_apart_and_survives_reopen()
{
    use crate::store::signing_delivery::{Phase, Record as Delivery, Stop, READ_TIME};
    use crate::table::member::PaymentDeliveryPhase as P;
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    let txid = psbt.unsigned_tx.compute_txid();
    for proposer in [0usize, 1] {
        let owners = (0..5).filter(|o| *o != proposer).collect::<Vec<_>>();
        supply_proposer(&mut members, proposer, &owners, &wallet);
        let review = members[proposer]
            .review_payment_at(&wallet, &psbt.serialize(), "p20", NOW)
            .unwrap();
        members[proposer]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .unwrap();
    }
    let root0 = payment_events(&members[0], txid);
    let root1 = payment_events(&members[1], txid);
    assert!(!root0.is_empty() && !root1.is_empty());
    let routes = ((1u16 << members[0].relays.len()) - 1) as u8;
    let digest = |m: &Member| {
        m.ledger
            .signing_outgoing(
                &txid,
                m.seal.public(),
                m.relay_list_hash,
                routes,
                &delivery_set(m, &txid),
            )
            .unwrap()
            .digest
    };
    let delivery = |m: &Member, at: u64| {
        m.payment_delivery(&txid, at)
            .unwrap()
            .expect("a saved local approval has a delivery record")
    };

    // Nothing acknowledged: Sharing. Every relay takes every original: Shared.
    let unsent = delivery(&members[0], NOW);
    assert_eq!(
        (
            unsent.phase,
            unsent.handed_off_messages,
            unsent.minimum_acknowledged_relays
        ),
        (P::Sharing, 0, 0)
    );
    assert!(unsent.required_messages >= 1);
    ack_all_relays(&mut members[0], &txid);
    let shared = delivery(&members[0], NOW);
    assert_eq!(shared.phase, P::Shared);
    assert_eq!(shared.handed_off_messages, shared.required_messages);
    let d1 = digest(&members[0]);
    let e0 = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();

    // 1. Exact Checking.
    let stale = members[0].ledger.next_signing_observation().unwrap();
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Read {
            txid: txid.to_byte_array(),
            generation: e0.generation,
            at: NOW,
            until: (NOW + 60).min(e0.expires),
            outbound: [9; 32],
            observation: stale,
            routes,
        })
        .unwrap();
    assert_eq!(
        delivery(&members[0], NOW).phase,
        P::Shared,
        "a read of another outgoing set is not Checking"
    );
    let observation = members[0].ledger.next_signing_observation().unwrap();
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Read {
            txid: txid.to_byte_array(),
            generation: e0.generation,
            at: NOW + 1,
            until: (NOW + 1 + 60).min(e0.expires),
            outbound: d1,
            observation,
            routes,
        })
        .unwrap();
    assert_eq!(delivery(&members[0], NOW + 1).phase, P::Checking);
    assert_eq!(
        delivery(&members[0], NOW + READ_TIME).phase,
        P::Checking,
        "inside the read's own limit"
    );
    assert_eq!(
        delivery(&members[0], NOW + 1 + READ_TIME).phase,
        P::Shared,
        "a read past its own limit is not Checking"
    );
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Checked {
            txid: txid.to_byte_array(),
            generation: e0.generation,
            at: NOW + 2,
            outbound: d1,
            observation,
            processed: routes,
        })
        .unwrap();
    let checked = delivery(&members[0], NOW + 2);
    assert_eq!(checked.phase, P::Checked);
    assert_eq!(checked.handed_off_messages, checked.required_messages);

    // 4. Reopen: the same projection.
    restart(&mut members[0], &layouts[0], "p20-checked");
    assert_eq!(delivery(&members[0], NOW + 2), checked);

    // 2. New local material after Checked: proposer 1's root arrives and this
    // member signs its part of it from its existing approval.
    absorb_events(&mut members[0], &wallet, &root1);
    members[0]
        .fixed_test_finish_public_inbox(&wallet, NOW + 3)
        .unwrap();
    assert_eq!(
        members[0].ledger.fixed_session_proposers(&txid).unwrap(),
        vec![0, 1]
    );
    for _ in 0..2 {
        members[0].ledger.musig2_chain_checked(txid, true);
        members[0].fixed_progress_pending(&wallet, NOW + 3).unwrap();
    }
    assert!(
        members[0]
            .ledger
            .fixed_test_journal()
            .fixed_acts
            .acts
            .values()
            .any(|a| {
                a.txid == txid.to_byte_array() && a.proposer == 1 && a.publication.is_some()
            }),
        "member 0 signed its part of proposer 1's session"
    );
    let e1 = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert_eq!(
        e1.phase,
        Phase::Sending,
        "new originals cannot inherit the old read fence"
    );
    assert_eq!(
        (e1.generation, e1.started, e1.expires),
        (e0.generation, e0.started, e0.expires)
    );
    let more = delivery(&members[0], NOW + 3);
    assert_eq!(more.phase, P::Sharing);
    assert!(more.required_messages > checked.required_messages);
    assert_eq!(
        more.handed_off_messages, checked.required_messages,
        "earlier originals keep their receipts"
    );
    let d2 = digest(&members[0]);
    assert_ne!(d2, d1, "a new outgoing set");
    // The new set runs the same exact cycle.
    ack_all_relays(&mut members[0], &txid);
    assert_eq!(delivery(&members[0], NOW + 4).phase, P::Shared);
    let observation2 = members[0].ledger.next_signing_observation().unwrap();
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Read {
            txid: txid.to_byte_array(),
            generation: e0.generation,
            at: NOW + 4,
            until: (NOW + 4 + 60).min(e0.expires),
            outbound: d2,
            observation: observation2,
            routes,
        })
        .unwrap();
    assert_eq!(delivery(&members[0], NOW + 4).phase, P::Checking);
    members[0]
        .ledger
        .record_signing_delivery(Delivery::Checked {
            txid: txid.to_byte_array(),
            generation: e0.generation,
            at: NOW + 5,
            outbound: d2,
            observation: observation2,
            processed: routes,
        })
        .unwrap();
    assert_eq!(delivery(&members[0], NOW + 5).phase, P::Checked);

    // 3. Completion is reported apart from delivery. Seats 2 and 3 approve
    // proposer 0's session; their approvals finish it on member 0.
    absorb_events(&mut members[2], &wallet, &root0);
    drain_inbox(&mut members[2], &wallet, &[txid]);
    let r2 = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &r2, NOW)
        .unwrap();
    let from2 = own_approval_events(&mut members[2], &txid);
    absorb_events(&mut members[3], &wallet, &root0);
    absorb_events(&mut members[3], &wallet, &from2);
    drain_inbox(&mut members[3], &wallet, &[txid]);
    let r3 = members[3].review_motion(&wallet, &txid).unwrap();
    members[3]
        .commit_approval(&wallet, &Chain, &r3, NOW)
        .unwrap();
    assert!(
        members[3]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some(),
        "fixture: seats 0, 2 and 3 finish proposer 0's session"
    );
    let from3 = own_approval_events(&mut members[3], &txid);
    absorb_events(&mut members[0], &wallet, &from2);
    absorb_events(&mut members[0], &wallet, &from3);
    for _ in 0..4 {
        members[0]
            .fixed_test_finish_public_inbox(&wallet, NOW + 6)
            .unwrap();
        if members[0]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some()
        {
            break;
        }
    }
    assert!(members[0]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    assert_eq!(members[0].frost_status(&txid).unwrap().state, "complete");
    // REVIEW: logged, not asserted (see NOTES.md, P20 item 3).
    eprintln!(
        "P20: completed, before the delivery turn: {:?}",
        delivery(&members[0], NOW + 6)
    );
    members[0].progress_signing_delivery(NOW + 6).unwrap();
    let done = members[0]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .unwrap();
    assert!(
        matches!(
            done.phase,
            Phase::Broadcasting { .. } | Phase::Stopped(Stop::Complete)
        ),
        "completion ends the signing wait: {done:?}"
    );
    assert_eq!((done.generation, done.expires), (e0.generation, e0.expires));
    let completed = delivery(&members[0], NOW + 6);
    assert!(
        !matches!(completed.phase, P::Checked | P::Checking),
        "a completed payment is not reported as a checked delivery: {completed:?}"
    );
    eprintln!("P20: completed, after the delivery turn: {completed:?}");

    // 4. Reopen after a checkpoint: the same projection and episode.
    members[0].ledger.checkpoint_journal_for_test().unwrap();
    restart(&mut members[0], &layouts[0], "p20-complete");
    assert_eq!(delivery(&members[0], NOW + 6), completed);
    assert_eq!(
        members[0]
            .ledger
            .signing_delivery_episode(&txid)
            .unwrap()
            .unwrap(),
        done
    );
    assert_eq!(members[0].frost_status(&txid).unwrap().state, "complete");
}

// ---------------------------------------------------------------------------
// 9. P4: a mempool conflict that is later evicted.
// ---------------------------------------------------------------------------

/// Tracker P4 "fixed when" (AVAILABILITY_ISSUES.md:414): a mempool-only conflict
/// that is later evicted, with the payment still completing. While a competing
/// spend sits in the mempool the payment is not reported dead
/// (phase.rs:113-126), but no new signing starts on it: seat 1's approval is
/// refused before any consent, delivery window, nonce use or message
/// (proposals.rs:568-577). Once the competitor is evicted, the same review is
/// approved, the payment completes, and dispatch hands off exactly one send.
#[test]
fn p4_a_mempool_conflict_that_is_later_evicted_holds_new_signing_and_the_payment_still_completes() {
    use crate::motion::nonce_window::Scheme::Frost;
    use crate::table::seams::{
        input_facts_allow_signed_submission, InputChainObservation, InputChainState,
    };
    use std::cell::Cell;
    /// A competing spend of every input: in the mempool (depth 0), confirmed
    /// (depth > 0), or evicted (None, the input unspent again).
    struct Competitor {
        depth: Cell<Option<u32>>,
        calls: Cell<u32>,
    }
    impl ChainView for Competitor {
        fn observe(&self, _: &Txid) -> ChainSnapshot {
            let depth = self.depth.get();
            ChainSnapshot {
                tip_height: 100,
                confirmations: 0,
                spender: depth.map(|_| Txid::from_byte_array([0xee; 32])),
                spender_confirmations: depth,
                is_fresh: true,
            }
        }
        fn inputs_actionable(&self, _: &[OutPoint]) -> bool {
            self.depth.get().is_none()
        }
        fn input_observations(&self, _: &Txid, inputs: &[OutPoint]) -> Vec<InputChainObservation> {
            inputs
                .iter()
                .map(|outpoint| InputChainObservation {
                    outpoint: *outpoint,
                    state: match self.depth.get() {
                        None => InputChainState::Unspent,
                        Some(depth) => InputChainState::Spent {
                            txid: Txid::from_byte_array([0xee; 32]),
                            confirmations: depth,
                            block: (depth > 0)
                                .then(|| bitcoin::BlockHash::from_byte_array([0xdd; 32])),
                        },
                    },
                })
                .collect()
        }
        fn inputs_submittable(&self, txid: &Txid, inputs: &[OutPoint]) -> bool {
            input_facts_allow_signed_submission(
                txid,
                inputs,
                &self.input_observations(txid, inputs),
            )
        }
        fn broadcast(&self, _: &Transaction) -> BroadcastOutcome {
            self.calls.set(self.calls.get() + 1);
            BroadcastOutcome::Accepted
        }
    }
    let (mut members, _, wallet, psbt) = setup();
    supply_proposer(&mut members, 0, &[1], &wallet);
    let review = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "evicted competitor", NOW)
        .unwrap();
    let txid = review.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    let windows = members[1].ledger.nonce_windows().unwrap();

    // 1. A competing spend of the input is in the mempool.
    let chain = Competitor {
        depth: Cell::new(Some(0)),
        calls: Cell::new(0),
    };
    let phase = members[1]
        .motion_state(&wallet, &chain, &txid)
        .unwrap()
        .snapshot
        .unwrap()
        .phase;
    assert!(
        !phase.is_terminal(),
        "a mempool competitor does not end the payment: {phase:?}"
    );
    assert_eq!(phase, crate::motion::phase::Phase::ReviewRequired);
    assert_eq!(
        members[1].commit_approval(&wallet, &chain, &review, NOW),
        Err(SpendError::InputsUnavailable),
        "no new signing against a competing spend"
    );
    assert!(members[1]
        .ledger
        .exact_authorization(&txid)
        .unwrap()
        .is_none());
    assert_eq!(members[1].ledger.nonce_windows().unwrap(), windows);
    assert!(members[1]
        .ledger
        .signing_delivery_episode(&txid)
        .unwrap()
        .is_none());
    assert!(members[1]
        .ledger
        .owed()
        .unwrap()
        .iter()
        .all(|r| r.txid != Some(txid)));
    assert!(
        !members[1].ledger.musig2_chain_fresh(&txid),
        "mempool competition is not signing evidence"
    );
    let state = members[1]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .unwrap();
    assert!(state.permits_signing() && !state.dispatch_paused && !state.discarded);
    assert_eq!(chain.calls.get(), 0);

    // 2. The competitor is evicted. The same review is approved and completes.
    chain.depth.set(None);
    members[1]
        .commit_approval(&wallet, &chain, &review, NOW)
        .unwrap();
    assert!(members[1]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());

    // 3. Dispatch hands off exactly one send.
    let now = members[1].runtime.now_unix().max(NOW);
    let candidate = members[1]
        .prepare_threshold_dispatch(&wallet, &chain, Frost, &txid, now + 10)
        .unwrap()
        .expect("an evicted competitor leaves the completed payment sendable");
    let handoff = members[1]
        .begin_threshold_dispatch(&wallet, &chain, candidate, now + 10)
        .unwrap()
        .expect("one send is handed off");
    assert_eq!(
        chain.calls.get(),
        0,
        "no backend call before the handoff is used"
    );
    assert_eq!(
        handoff.send(&chain),
        crate::motion::broadcast::Sent::Accepted
    );
    assert_eq!(chain.calls.get(), 1);

    // The proposer completes it too, from seat 1's messages.
    let finished = payment_events(&members[1], txid);
    absorb_events(&mut members[0], &wallet, &finished);
    drain_inbox(&mut members[0], &wallet, &[txid]);
    assert!(members[0]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    let stored = members[0].ledger.motion(&txid).unwrap().unwrap();
    let held = members[0].frost_hold(&wallet, &stored.psbt, &txid).unwrap();
    assert!(held.complete());
    held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap())
        .unwrap();
}

/// Child half of the supply test: seat 1 reopens the parent's store over the
/// same host-marker folder and explicitly publishes one offer with one cut
/// armed. Does nothing unless the parent named a store.
#[cfg(any(test, feature = "test-support"))]
#[test]
fn fixed_supply_crash_child() {
    let Ok(home) = std::env::var("MDK_SUPPLY_CRASH_HOME") else {
        return;
    };
    crate::table::nonce_marker::install_for_this_thread(std::sync::Arc::new(
        crate::table::nonce_marker::TestFileMarker::new(
            std::env::var("MDK_SUPPLY_CRASH_HOST").unwrap().into(),
        ),
    ));
    let (mut members, _, _, _) = setup_quorum(2, 2);
    restart(
        &mut members[1],
        &StoreLayout::beside(std::path::Path::new(&home), "member"),
        "supply-crash-child",
    );
    std::env::set_var(
        crate::table::cut::Cut::VARIABLE,
        std::env::var("MDK_SUPPLY_CRASH_CUT").unwrap(),
    );
    members[1].fixed_publish_window(0, NOW).unwrap();
    panic!("the requested supply cut was not reached");
}

/// The manual offer test fixture still publishes through the real journal and
/// outbox. A shutdown between those writes must preserve the original seal.
#[test]
fn manual_offer_reopens_at_the_saved_and_queued_cuts() {
    use crate::table::{cut::Cut, nonce_marker};
    use std::os::unix::process::ExitStatusExt;
    for cut in [Cut::FixedOfferSaved, Cut::FixedOfferQueued] {
        let (mut members, layouts, _, _) = setup_quorum(2, 2);
        let root = layouts[1].database.parent().unwrap();
        let host = root.join("offer-test-host");
        std::fs::create_dir_all(&host).unwrap();
        nonce_marker::install_for_this_thread(std::sync::Arc::new(
            nonce_marker::TestFileMarker::new(host.clone()),
        ));
        let spare = root.join("spare");
        std::fs::create_dir_all(&spare).unwrap();
        drop(std::mem::replace(
            &mut members[1].ledger,
            Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
        ));
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "table::member::frost_session::tests::fixed_supply_crash_child",
            ])
            .env("MDK_SUPPLY_CRASH_HOME", root)
            .env("MDK_SUPPLY_CRASH_HOST", &host)
            .env("MDK_SUPPLY_CRASH_CUT", cut.name())
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(6));
        let member = &mut members[1];
        restart(member, &layouts[1], cut.name());
        let windows = member.ledger.nonce_windows().unwrap();
        assert_eq!(windows.windows.len(), 1);
        let (&id, window) = windows.windows.first_key_value().unwrap();
        assert_eq!(window.used(), 0);
        let original = member.ledger.fixed_own_offer(id).unwrap().unwrap();
        let owed = member.ledger.owed_nonce_windows().unwrap();
        if cut == Cut::FixedOfferSaved {
            assert!(owed.is_empty());
            assert_eq!(member.fixed_publish_window(0, NOW).unwrap(), id);
        } else {
            assert_eq!(owed.len(), 1);
        }
        assert_eq!(member.ledger.fixed_own_offer(id).unwrap(), Some(original));
        assert_eq!(member.ledger.owed_nonce_windows().unwrap().len(), 1);
        assert_eq!(member.ledger.nonce_windows().unwrap(), windows);
        nonce_marker::clear_for_this_thread();
    }
}

/// An approval this seat signed and saved, but has not released, must never
/// complete a payment: a completion built from it would publish its partial
/// past the release checks. Once it is released, the same approvals finish.
#[test]
fn an_own_approval_saved_but_not_released_never_completes_a_payment() {
    use crate::store::{latch::LatchState, proposals::ExactAuthorization};
    use crate::table::nonce_marker;
    let marker = std::sync::Arc::new(nonce_marker::MemoryMarker::default());
    nonce_marker::install_for_this_thread(marker.clone());
    let (mut members, _layouts, wallet, psbt) = setup_threshold(3);
    for seat in [1usize, 2] {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let offers = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let r = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "release before completion", NOW)
        .unwrap();
    let txid = r.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &r, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    for seat in [1usize, 2] {
        absorb_events(&mut members[seat], &wallet, &proposal);
        members[seat]
            .fixed_test_finish_public_inbox(&wallet, NOW)
            .unwrap();
    }
    // Seat 1 signs and saves its approval, but its release step never runs.
    let checked = members[1]
        .fixed_held_session(&wallet, &txid)
        .unwrap()
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .ledger
        .fixed_prepare_signing_payment(txid, checked.profile(), checked.baseline(), 1)
        .unwrap();
    crate::table::fixed_proposing::authorize_payment(
        &mut members[1].ledger,
        &ExactAuthorization {
            txid,
            outpoints: review.inputs.clone(),
            baseline_commitment: checked.baseline(),
            review_commitment: checked.review_commitment(),
            terms_id: review.terms_id,
            incarnation: review.incarnation,
            recovered: false,
            state: LatchState::Signing,
        },
    )
    .unwrap();
    members[1]
        .observe_proposal_chain(&txid, &review.inputs, &Chain)
        .unwrap();
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & 2 != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let policy = members[1].frost_policy().cloned().unwrap();
    let secret = members[1].seal.secret;
    let share = members[1].frost_share.take().unwrap();
    let act = {
        let source = crate::motion::signing_context::Preprocessor::frost(
            &policy,
            1,
            &secret,
            share.as_ref(),
        );
        crate::table::fixed_signing::approve(
            &mut members[1].ledger,
            marker.as_ref(),
            &checked,
            1,
            &groups,
            &checked.manifest().encode().unwrap(),
            &source,
        )
        .unwrap()
    };
    members[1].frost_share = Some(share);
    assert!(act.result.is_some() && act.released.is_none());
    // Seat 2 approves normally, and its approval reaches seat 1. Together with
    // seat 1's saved partial, group {0, 1, 2} would be complete.
    let review2 = members[2].review_motion(&wallet, &txid).unwrap();
    members[2]
        .commit_approval(&wallet, &Chain, &review2, NOW)
        .unwrap();
    let packets = payment_events(&members[2], txid);
    absorb_events(&mut members[1], &wallet, &packets);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    assert!(
        members[1]
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_none(),
        "an unreleased own approval completed the payment"
    );
    // Releasing it through the ordinary path finishes the payment (and then
    // retires the finished private work, so the act itself is gone).
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    assert!(members[1]
        .ledger
        .fixed_payment(&txid)
        .unwrap()
        .unwrap()
        .completion
        .is_some());
    nonce_marker::clear_for_this_thread();
}

/// A copy restored from before a payment arrived can receive its own seat's
/// decline before the payment's manifest. The decline is staged then, and must
/// apply when the manifest is admitted: the payment is never approvable here.
#[test]
fn a_decline_that_arrives_before_its_manifest_applies_at_admission() {
    fn copy_store(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let path = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_store(&e.path(), &path)
            } else {
                std::fs::copy(e.path(), path).unwrap();
            }
        }
    }
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for seat in [1usize, 2] {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let offers = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    // A backup of seat 1 from before the payment exists.
    let root = layouts[1].database.parent().unwrap();
    let before = root.with_extension("before-payment");
    let spare = root.with_extension("before-payment-spare");
    std::fs::create_dir_all(&spare).unwrap();
    drop(std::mem::replace(
        &mut members[1].ledger,
        Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
    ));
    copy_store(root, &before);
    restart(&mut members[1], &layouts[1], "live-before-payment");
    let r = members[0]
        .review_payment_at(
            &wallet,
            &psbt.serialize(),
            "declined before its manifest",
            NOW,
        )
        .unwrap();
    let txid = r.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &r, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .decline_motion(&wallet, &review, [7; 32], NOW)
        .unwrap();
    let decline = payment_events(&members[1], txid);
    assert!(!decline.is_empty());
    // Restore the backup. The decline reaches it first, then the manifest.
    let restored = StoreLayout::beside(&before, "member");
    restart(&mut members[1], &restored, "restored-before-payment");
    assert!(members[1]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .is_none());
    absorb_events(&mut members[1], &wallet, &decline);
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    let state = members[1]
        .ledger
        .proposal_lifecycle(&txid)
        .unwrap()
        .expect("the manifest is admitted");
    assert!(
        state.local_declined,
        "this seat's own earlier decline must apply at admission"
    );
    assert!(state.declines.iter().any(|d| d.slot == 1));
    assert!(
        members[1]
            .commit_approval(&wallet, &Chain, &review, NOW)
            .is_err(),
        "a declined payment can't be approved"
    );
}

/// A copy restored from before this seat approved can hold the seat's own
/// published approval before it has processed it. Declining then would
/// contradict a signature the seat already released, so it is refused.
#[test]
fn a_restored_copy_cannot_decline_what_its_own_published_approval_signed() {
    fn copy_store(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        std::fs::set_permissions(to, std::fs::metadata(from).unwrap().permissions()).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let path = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy_store(&e.path(), &path)
            } else {
                std::fs::copy(e.path(), path).unwrap();
            }
        }
    }
    let (mut members, layouts, wallet, psbt) = setup_threshold(3);
    for seat in [1usize, 2] {
        members[seat].fixed_publish_window(0, NOW).unwrap();
        let offers = members[seat]
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| (members[seat].publisher.public(), r.event_json))
            .collect::<Vec<_>>();
        absorb_events(&mut members[0], &wallet, &offers);
        members[0].fixed_promote_ready_offers(19).unwrap();
    }
    let r = members[0]
        .review_payment_at(&wallet, &psbt.serialize(), "approved then restored", NOW)
        .unwrap();
    let txid = r.txid();
    members[0]
        .commit_approval(&wallet, &Chain, &r, NOW)
        .unwrap();
    let proposal = payment_events(&members[0], txid);
    absorb_events(&mut members[1], &wallet, &proposal);
    members[1]
        .fixed_test_finish_public_inbox(&wallet, NOW)
        .unwrap();
    // A backup of seat 1 with the payment admitted but not yet approved.
    let root = layouts[1].database.parent().unwrap();
    let before = root.with_extension("before-own-approval");
    let spare = root.with_extension("before-own-approval-spare");
    std::fs::create_dir_all(&spare).unwrap();
    drop(std::mem::replace(
        &mut members[1].ledger,
        Ledger::open(&StoreLayout::beside(&spare, "member"), &mut OsEntropy).unwrap(),
    ));
    copy_store(root, &before);
    restart(&mut members[1], &layouts[1], "live-own-approval-decline");
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    members[1]
        .commit_approval(&wallet, &Chain, &review, NOW)
        .unwrap();
    let approval = payment_events(&members[1], txid);
    assert!(!approval.is_empty());
    let restored = StoreLayout::beside(&before, "member");
    restart(&mut members[1], &restored, "restored-own-approval-decline");
    assert!(
        members[1].proposal_decline_eligible(&txid).unwrap(),
        "control: the backup alone could decline"
    );
    // The seat's own approval arrives but has not been processed yet.
    absorb_events(&mut members[1], &wallet, &approval);
    assert!(!members[1].proposal_decline_eligible(&txid).unwrap());
    let review = members[1].review_motion(&wallet, &txid).unwrap();
    assert!(members[1]
        .decline_motion(&wallet, &review, [8; 32], NOW)
        .is_err());
    assert!(
        !members[1]
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .local_declined
    );
}

#[path = "tally_member_tests.rs"]
mod tally_members;
