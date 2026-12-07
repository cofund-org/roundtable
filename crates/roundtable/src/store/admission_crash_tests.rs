//! Real process-death qualification for protected first and update admissions.
//! This module is included from `admission.rs` only with `test-support`.

use super::*;
use crate::socket::seams::Entropy;
use crate::table::cut::Cut;
use crate::table::seams::StoreLayout;
use bitcoin::secp256k1::{Keypair, Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey};
use bitcoin::{absolute, transaction, Amount, ScriptBuf, Sequence, Transaction, TxIn, Witness};
use std::os::unix::process::ExitStatusExt as _;
use std::process::{Command, Stdio};

struct FixedEntropy;
impl Entropy for FixedEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Option<()> {
        bytes.fill(0x67);
        Some(())
    }
}

fn carriers() -> (Bundle, Bundle, bitcoin::PublicKey) {
    let secp = Secp256k1::new();
    let author = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
    let outpoint = OutPoint {
        txid: Txid::from_byte_array([3; 32]),
        vout: 1,
    };
    let transaction = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: outpoint,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let txid = transaction.compute_txid();
    let first = Bundle {
        context: [0x44; 32],
        owner: 1,
        header: Header {
            txid,
            memo: "Original note".into(),
            proposer_slot: 1,
            replaces: None,
        },
        psbt: Psbt::from_unsigned_tx(transaction).unwrap().serialize(),
        artifact: RetainedArtifact {
            logical_id: [0x45; 32],
            author: XOnlyPublicKey::from_keypair(&author).0,
            seal_json: b"first exact authenticated seal".to_vec(),
            txid,
        },
        evidence: vec![InputEvidence::new(
            0,
            outpoint,
            TxOut {
                value: Amount::from_sat(2_000),
                script_pubkey: ScriptBuf::new(),
            },
            Keychain::External,
            0,
        )],
        protocol: ProtocolPlan::P2wsh,
        prior: None,
    };
    let mut update = first.clone();
    update.owner = 2;
    update.header.memo = "Another member's note".into();
    update.header.proposer_slot = 2;
    update.artifact.logical_id = [0x46; 32];
    update.artifact.seal_json = b"second exact authenticated seal".to_vec();
    let key = SecretKey::from_slice(&[2; 32]).unwrap();
    let public = bitcoin::PublicKey::new(SecpPublicKey::from_secret_key(&secp, &key));
    let signature = bitcoin::ecdsa::Signature::sighash_all(
        secp.sign_ecdsa(&Message::from_digest([7; 32]), &key),
    );
    let mut psbt = Psbt::deserialize(&update.psbt).unwrap();
    psbt.inputs[0].partial_sigs.insert(public, signature);
    update.psbt = psbt.serialize();
    (first, update, public)
}

fn stage(ledger: &mut Ledger, bundle: &Bundle) -> TicketId {
    ledger
        .prepare_admission(
            bundle.context,
            bundle.owner,
            3,
            &bundle.header,
            &bundle.psbt,
            &bundle.artifact,
            &bundle.evidence,
            &bundle.protocol,
            false,
        )
        .unwrap()
}

fn apply(ledger: &mut Ledger, bundle: &Bundle, ticket: TicketId, first: bool) {
    let inputs = ledger.admission_receipt_inputs(&[ticket]).unwrap();
    ledger
        .transaction(|tx| {
            if first {
                Ledger::sight(
                    tx,
                    &bundle.header,
                    &bundle.psbt,
                    crate::motion::header::FirstSeenFrom::Peer,
                )?;
                tx.execute(
                    "UPDATE motions SET intake_member=?2 WHERE txid=?1",
                    rusqlite::params![bundle.header.txid.to_byte_array().as_slice(), bundle.owner],
                )
                .map_err(|_| LedgerError::Io)?;
            } else {
                let old: Vec<u8> = tx
                    .query_row(
                        "SELECT psbt FROM motions WHERE txid=?1",
                        [bundle.header.txid.to_byte_array().as_slice()],
                        |row| row.get(0),
                    )
                    .map_err(|_| LedgerError::Io)?;
                let merged = merge_protected_cells(&old, &bundle.psbt)?;
                tx.execute(
                    "UPDATE motions SET psbt=?2 WHERE txid=?1",
                    rusqlite::params![bundle.header.txid.to_byte_array().as_slice(), merged],
                )
                .map_err(|_| LedgerError::Io)?;
            }
            ledger.retain_artifact(tx, &bundle.artifact, 0)?;
            apply_receipts(tx, &inputs)
        })
        .unwrap();
    ledger.finish_admissions(&[ticket]).unwrap();
}

#[test]
fn admission_process_crash_child() {
    let Ok(root) = std::env::var("MDK_ADMISSION_CRASH_ROOT") else {
        return;
    };
    let cut = std::env::var("MDK_ADMISSION_ARM").expect("armed cut");
    let update_mode = std::env::var("MDK_ADMISSION_UPDATE").is_ok();
    let layout = StoreLayout::beside(std::path::Path::new(&root), "member");
    let (first, update, _) = carriers();
    let mut ledger = Ledger::open(&layout, &mut FixedEntropy).unwrap();
    if update_mode {
        let id = stage(&mut ledger, &first);
        apply(&mut ledger, &first, id, true);
    }
    std::env::set_var(Cut::VARIABLE, cut);
    let target = if update_mode { &update } else { &first };
    let id = stage(&mut ledger, target);
    apply(&mut ledger, target, id, !update_mode);
    panic!("armed admission crash cut was not reached");
}

#[test]
fn real_sigkill_admission_cuts_recover_exact_first_and_update_evidence() {
    for update_mode in [false, true] {
        for cut in [
            Cut::AdmissionStaged,
            Cut::AdmissionPrepared,
            Cut::AdmissionBeforeApplied,
            Cut::AdmissionAfterApplied,
        ] {
            let root = std::env::temp_dir().join(format!(
                "mdk-admission-crash-{}-{}-{}",
                std::process::id(),
                if update_mode { "update" } else { "first" },
                cut.name(),
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir(&root).unwrap();
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "store::orderings::admission::crash_tests::admission_process_crash_child",
                    "--nocapture",
                ])
                .env("MDK_ADMISSION_CRASH_ROOT", &root)
                .env("MDK_ADMISSION_ARM", cut.name())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if update_mode {
                child.env("MDK_ADMISSION_UPDATE", "1");
            }
            let status = child.status().unwrap();
            assert_eq!(
                status.signal(),
                Some(9),
                "{} must die by SIGKILL",
                cut.name()
            );

            let layout = StoreLayout::beside(&root, "member");
            let (first, update, public) = carriers();
            let target = if update_mode { &update } else { &first };
            let ticket = ticket_id(&[0x67; 32], &target.context, &target.artifact.logical_id);
            let mut reopened = Ledger::open(&layout, &mut FixedEntropy).unwrap();
            if cut == Cut::AdmissionStaged {
                assert!(reopened
                    .with_journal_index(|index| Ok(index.admission.get(&ticket).is_none()))
                    .unwrap());
                let id = stage(&mut reopened, target);
                assert_eq!(id, ticket);
                apply(&mut reopened, target, id, !update_mode);
            }
            let ticket_state = reopened
                .with_journal_index(|index| Ok(index.admission.get(&ticket).unwrap().clone()))
                .unwrap();
            assert_eq!(ticket_state.phase, Phase::Applied);
            let protected = reopened
                .signing_blobs(false)
                .unwrap()
                .read(&ticket_state.prepared.bundle)
                .unwrap();
            assert_eq!(protected, target.encode().unwrap());
            let held = reopened.motion(&first.header.txid).unwrap().unwrap();
            assert_eq!(held.header, first.header);
            if update_mode {
                let psbt = Psbt::deserialize(&held.psbt).unwrap();
                assert!(psbt.inputs[0].partial_sigs.contains_key(&public));
            }
            assert!(!reopened.has_signing_intent(&first.header.txid));
            drop(reopened);
            // Database-only rollback after crash recovery: the protected
            // admission bundle must restore both first and update evidence.
            let db = crate::store::sqlite::open(&layout.database).unwrap();
            db.execute("DELETE FROM admission_receipts", []).unwrap();
            db.execute("DELETE FROM proposal_comments", []).unwrap();
            db.execute("DELETE FROM retained_artifacts", []).unwrap();
            db.execute("DELETE FROM motions", []).unwrap();
            drop(db);
            let recovered = Ledger::open(&layout, &mut FixedEntropy).unwrap();
            let held = recovered.motion(&first.header.txid).unwrap().unwrap();
            assert_eq!(held.header, first.header);
            if update_mode {
                let psbt = Psbt::deserialize(&held.psbt).unwrap();
                assert!(psbt.inputs[0].partial_sigs.contains_key(&public));
            }
            assert!(!recovered.has_signing_intent(&first.header.txid));
            drop(recovered);
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
