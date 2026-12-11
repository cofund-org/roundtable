//! MuSig2 canonical payment review and projection for fixed signing sessions.

use super::spending::{map_merge, ReviewedPayment, SpendError};
use super::Member;
use crate::crypto::stream::Plane;
use crate::envelope::payload::Payload;
use crate::envelope::payload::MAX_MEMO_BYTES;
use crate::motion::header::{Adopted, Header};
use crate::motion::{musig2 as musig_hold, HeldKeyPath};
use crate::store::orderings::LedgerError;
use crate::store::proposals::MotionIndexUpdate;
use crate::table::seams::WalletView;
use bitcoin::{Psbt, Transaction, Txid, Witness};
use roundtable_core::spend_verification::script::musig2::RangedMusig2;

impl Member {
    pub(super) fn musig2_hold(
        &self,
        wallet: &impl WalletView,
        bytes: &[u8],
        txid: &Txid,
    ) -> Result<HeldKeyPath, SpendError> {
        musig_hold::hold(self.formed_musig2()?, wallet, bytes, txid).map_err(map_merge)
    }

    pub(super) fn formed_musig2(&self) -> Result<&RangedMusig2, SpendError> {
        if self.plane != Plane::Table {
            return Err(SpendError::NotFormed);
        }
        self.musig2_policy().ok_or(SpendError::NotFormed)
    }

    pub(super) fn review_musig2_payment(
        &mut self,
        wallet: &impl WalletView,
        psbt_bytes: &[u8],
        memo: &str,
        now: u64,
    ) -> Result<ReviewedPayment, SpendError> {
        self.prepare_musig2_payment(wallet, psbt_bytes, memo, None, now)
    }
    pub(super) fn prepare_musig2_payment(
        &mut self,
        wallet: &impl WalletView,
        psbt_bytes: &[u8],
        memo: &str,
        replaces: Option<Txid>,
        now: u64,
    ) -> Result<ReviewedPayment, SpendError> {
        self.formed_musig2()?;
        self.ensure_usable()?;
        if memo.len() > MAX_MEMO_BYTES {
            return Err(SpendError::TooLarge);
        }
        let parsed = Psbt::deserialize(psbt_bytes).map_err(|_| SpendError::InvalidPayment)?;
        let txid = parsed.unsigned_tx.compute_txid();
        let held = self.musig2_hold(wallet, psbt_bytes, &txid)?;
        self.check_key_path_operation(&held)?;
        if held.complete() {
            return Err(SpendError::InvalidPayment);
        }
        let header = Header {
            txid,
            memo: memo.to_owned(),
            proposer_slot: self.identity.my_slot,
            replaces,
        };
        self.ledger
            .current_configuration_id()?
            .ok_or(SpendError::InvalidPayment)?;
        if self.ledger.motion(&txid)?.is_some() {
            if self
                .ledger
                .proposal_lifecycle(&txid)?
                .is_none_or(|state| !state.is_transaction || !state.admission_ready)
            {
                return Err(LedgerError::ProposalIneligible.into());
            }
        } else {
            if self
                .ledger
                .pending_local_motions_at(self.identity.my_slot)?
                >= 32
            {
                return Err(SpendError::ProposalLimit);
            }
            let origin = self.original_terms_for_preparation(&header, now)?;
            Payload::PsbtWithTerms {
                wallet_id: self.identity.wallet_id,
                unsigned_txid: header.txid,
                proposer_slot: header.proposer_slot,
                memo: header.memo.clone(),
                replaces: header.replaces,
                psbt: held.psbt_bytes(),
                origin_stamp: origin.proof.clone(),
            }
            .encode()
            .map_err(|_| SpendError::TooLarge)?;
            if self
                .ledger
                .prepare_motion_with_origin(&header, &held.psbt_bytes(), &origin)?
                == Adopted::Altered
            {
                return Err(SpendError::ReviewChanged);
            }
        }
        if !self
            .ledger
            .proposal_lifecycle(&txid)?
            .ok_or(SpendError::NoSuchMotion)?
            .permits_signing()
        {
            return Err(LedgerError::ProposalClosed.into());
        }
        self.ledger.mark_proposal_live(&txid)?;
        self.index_musig2_proposal(&txid, &held, None)?;
        self.review_musig2_from_held(&txid, &held)
    }

    pub(super) fn review_musig2_motion(
        &self,
        wallet: &impl WalletView,
        txid: &Txid,
    ) -> Result<ReviewedPayment, SpendError> {
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let held = self.musig2_hold(wallet, &stored.psbt, txid)?;
        self.review_musig2_from_held(txid, &held)
    }

    pub(super) fn review_musig2_from_held(
        &self,
        txid: &Txid,
        held: &HeldKeyPath,
    ) -> Result<ReviewedPayment, SpendError> {
        let stored = self.ledger.motion(txid)?.ok_or(SpendError::NoSuchMotion)?;
        let lifecycle = self
            .ledger
            .proposal_lifecycle(txid)?
            .ok_or(SpendError::NoSuchMotion)?;
        let inputs: Vec<_> = held.evidence.iter().map(|e| e.outpoint()).collect();
        let (overlap_fingerprint, overlap_count) =
            self.proposal_overlap_fingerprint(txid, &inputs)?;
        let payment_commitment = crate::motion::signing_context::Context::for_policy(
            self.fixed_profile(self.identity.my_slot, held.evidence.len())?,
            self.identity.network,
            crate::motion::key_path::KeyPathPolicy::Musig2(self.formed_musig2()?.clone()),
            held,
        )
        .map_err(|_| SpendError::InvalidPayment)?
        .payment_review();
        Ok(ReviewedPayment {
            payment_commitment: Some(payment_commitment),
            wallet_id: self.identity.wallet_id,
            configuration: Some(
                self.ledger
                    .current_configuration_id()?
                    .ok_or(SpendError::InvalidPayment)?,
            ),
            draft: self.formation.draft().ok_or(SpendError::NotFormed)?,
            header: stored.header,
            baseline_commitment: crate::motion::key_path::baseline_commitment(
                &held.psbt.unsigned_tx,
                &held.evidence,
            ),
            inputs,
            payment: held.payment.clone(),
            incarnation: lifecycle.incarnation,
            terms_id: lifecycle.origin.as_ref().map(|origin| origin.terms_id),
            lifecycle_generation: lifecycle.generation,
            pause_generation: lifecycle.dispatch_pause_generation,
            overlap_fingerprint,
            overlap_count,
        })
    }

    /// Fixed session progress: verified nonce and signature counts.
    pub fn musig2_counts(&self, txid: &Txid) -> Result<(usize, usize), SpendError> {
        self.formed_musig2()?;
        let view = self.fixed_view(txid)?;
        Ok((view.nonce_seats, view.signatures))
    }

    pub(super) fn index_musig2_proposal(
        &mut self,
        txid: &Txid,
        held: &HeldKeyPath,
        display: Option<(Vec<u8>, u64, String)>,
    ) -> Result<(), SpendError> {
        let n = self.formed_musig2()?.signer_count();
        let (_, partials) = self.musig2_counts(txid)?;
        let own = self.fixed_view(txid)?.signature_saved;
        let inputs: Vec<_> = held.evidence.iter().map(|e| e.outpoint()).collect();
        let (summary, amount_sat, recipient) = display
            .map_or((None, None, None), |(bytes, amount, recipient)| {
                (Some(bytes), Some(amount), Some(recipient))
            });
        self.ledger.update_motion_index(&MotionIndexUpdate {
            txid: *txid,
            inputs,
            amount_sat,
            recipient,
            signatures: partials as u32,
            threshold: n as u32,
            own_cells: own,
            own_complete: own,
            quorum_complete: held.complete() || partials == n,
            details_available: summary.is_some(),
            summary,
            recovered_authorization: None,
        })?;
        Ok(())
    }

    pub(super) fn extract_musig2_tx(psbt: &Psbt) -> Result<Transaction, SpendError> {
        if psbt.inputs.is_empty() || psbt.inputs.len() != psbt.unsigned_tx.input.len() {
            return Err(SpendError::InvalidPayment);
        }
        let mut tx = psbt.unsigned_tx.clone();
        for (index, input) in psbt.inputs.iter().enumerate() {
            let sig = input.tap_key_sig.ok_or(SpendError::Signing)?;
            if sig.sighash_type != bitcoin::sighash::TapSighashType::Default
                || !tx.input[index].script_sig.is_empty()
            {
                return Err(SpendError::InvalidPayment);
            }
            tx.input[index].witness = Witness::from_slice(&[sig.to_vec()]);
        }
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::motion::header::Header;
    use crate::motion::key_path::KeyPathPolicy;
    use crate::table::negotiation::OperatingPolicy;
    use crate::store::orderings::LedgerError;
    use crate::table::member::{AccountKey, Identity, SpendError};
    use crate::table::seams::{
        BroadcastOutcome, ChainSnapshot, ChainView, ResolvedInput, StoreLayout,
    };
    use bitcoin::bip32::Xpriv;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bitcoin::taproot::Signature as TapSignature;
    use bitcoin::{
        absolute, transaction, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxOut, Witness,
    };
    use roundtable_core::spend_verification::script::musig2::{
        aggregate_nonces, create_partial, finalize_signature, generate_secnonce, parse_pubnonce,
        public_nonce,
    };
    use roundtable_core::spend_verification::script::Keychain;
    use std::str::FromStr as _;

    const NOW: u64 = 1_788_750_000;

    struct Wallet(ResolvedInput);
    impl WalletView for Wallet {
        fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
            (*outpoint == self.0.outpoint).then(|| self.0.clone())
        }
    }
    struct Live;
    impl ChainView for Live {
        fn observe(&self, _: &Txid) -> ChainSnapshot {
            ChainSnapshot {
                tip_height: 101,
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

    fn account(seed: u8) -> AccountKey {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &[seed; 32]).unwrap();
        let path = bitcoin::bip32::DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
        AccountKey::new(
            master.fingerprint(&secp),
            path.clone(),
            master.derive_priv(&secp, &path).unwrap(),
        )
    }

    fn member(name: &str, slot: u8, seed: u8, policy: &RangedMusig2) -> Member {
        // Every signing uses pooled nonces, which need a host marker.
        crate::table::nonce_marker::ensure_for_this_thread();
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let run = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "mdk-musig2-{name}-{slot}-{}-{run}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let layout = StoreLayout::beside(&directory, "member");
        let identity = Identity {
            session_id: [0x24; 32],
            wallet_id: [0x35; 32],
            network: Network::Regtest.into(),
            members: policy.signer_count(),
            threshold: policy.signer_count() as u16,
            my_slot: slot,
            table_created: NOW - 3600,
        };
        let seals: Vec<_> = (0x11..0x11 + policy.signer_count() as u8)
            .map(|value| SecretKey::from_slice(&[value; 32]).unwrap()).collect();
        let mut member = Member::threshold_fixture(
            &layout,
            identity,
            account(seed),
            &seals,
            [0x46; 32],
            [0x57; 32],
            vec!["ws://127.0.0.1:1/".into()],
            "Test table",
            NOW,
        );
        member.operating_policy = Some(OperatingPolicy::KeyPath(KeyPathPolicy::Musig2(
            policy.clone(),
        )));
        struct Fixed;
        impl crate::socket::seams::Clock for Fixed {
            fn now_unix(&self) -> u64 {
                NOW
            }
        }
        member.runtime =
            crate::table::runtime::Runtime::new(Fixed, super::super::OsEntropy, |_, _| {
                Err(crate::socket::seams::LinkError::Closed)
            });
        member
    }

    // These low-level fixtures bypass negotiation: every participating store
    // is bound to the same configuration.
    const CONFIGURATION: [u8; 32] = [1; 32];
    fn bind_pair(a: &mut Member, b: &mut Member) {
        a.ledger.select_proposal_policy(CONFIGURATION).unwrap();
        b.ledger.select_proposal_policy(CONFIGURATION).unwrap();
    }

    fn coin(policy: &RangedMusig2) -> (Wallet, Psbt) {
        payment(policy, false)
    }

    fn payment_with_change(policy: &RangedMusig2) -> (Wallet, Psbt) {
        payment(policy, true)
    }

    fn payment(policy: &RangedMusig2, with_change: bool) -> (Wallet, Psbt) {
        let txout = TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: policy.script_pubkey(Keychain::External, 0).unwrap(),
        };
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![txout.clone()],
        };
        let coin = OutPoint {
            txid: funding.compute_txid(),
            vout: 0,
        };
        let outputs = if with_change {
            vec![
                TxOut {
                    value: Amount::from_sat(25_000),
                    script_pubkey: ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array(
                        [0x11; 20],
                    )),
                },
                TxOut {
                    value: Amount::from_sat(73_000),
                    script_pubkey: policy.script_pubkey(Keychain::Internal, 0).unwrap(),
                },
            ]
        } else {
            vec![TxOut {
                value: Amount::from_sat(98_000),
                script_pubkey: policy.script_pubkey(Keychain::External, 1).unwrap(),
            }]
        };
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: coin,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: outputs,
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).unwrap();
        psbt.inputs[0].witness_utxo = Some(txout.clone());
        if with_change {
            psbt.outputs[1].tap_internal_key =
                Some(bitcoin::secp256k1::XOnlyPublicKey::from_slice(&[0x22; 32]).unwrap());
        }
        (
            Wallet(ResolvedInput {
                outpoint: coin,
                txout,
                keychain: Keychain::External,
                derivation_index: 0,
            }),
            psbt,
        )
    }

    fn pump_signing_outbox(from: &Member, to: &mut Member, wallet: &impl WalletView) {
        let events = from
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|row| row.txid.is_some())
            .map(|row| row.event_json)
            .collect::<Vec<_>>();
        let turn = pump_signing_events(from, to, wallet, &events);
        assert_eq!(turn.refused, Default::default());
    }

    fn pump_signing_events(
        from: &Member,
        to: &mut Member,
        wallet: &impl WalletView,
        events: &[Vec<u8>],
    ) -> crate::table::pump::Turn {
        let mut publishers = vec![from.publisher.public(), to.publisher.public()];
        // A restored observer may receive its own earlier author's messages.
        // It is one authenticated publisher, not two roster entries.
        publishers.sort_unstable();
        publishers.dedup();
        let addressing =
            crate::addressing::TableStream::participants(from.publisher.public(), publishers)
                .unwrap();
        // The authenticated configuration id is held by the ledger; the pump
        // reads only the policy choice and operation envelope from this value.
        let envelope = crate::table::negotiation::Configuration {
            setup: [9; 32],
            choice: crate::table::negotiation::Choice::Musig2Tally,
            members: vec![],
            limits: crate::table::negotiation::Limits::CEILINGS,
            recipients: vec![0, 1, 2, 3, 4],
            behaviors: vec![0],
        };
        let progress = crate::socket::courier::Progress {
            observed_at: NOW,
            admitted: events
                .iter()
                .map(|event| {
                    crate::socket::event::admit(
                        event,
                        &addressing,
                        crate::socket::event::Window {
                            table_created: NOW - 3600,
                            backdate_margin: 3600,
                            now: NOW,
                        },
                    )
                    .unwrap()
                })
                .collect(),
            ..Default::default()
        };
        let roster = to
            .joins
            .iter()
            .map(|(slot, (key, _))| (*slot, *key))
            .collect::<Vec<_>>();
        let turn = crate::table::pump::absorb(
            &mut to.ledger,
            &crate::table::pump::Absorbing {
                negotiated: Some(&envelope),
                stream: &to.stream,
                wallet_id: &to.identity.wallet_id,
                plane: Plane::Table,
                policy: to.operating_policy.as_ref(),

                wallet,
                roster: &roster,
                p2mr: None,
                context: Some(&to.context),
                my_slot: Some(to.identity.my_slot),
                own_account: Some(to.account.cosigner().account_xpub()),
                relay_list_hash: None,
                relay_count: 0,
            },
            progress,
        )
        .unwrap();
        turn
    }

    fn bootstrap_pair(label: &str) -> (Member, Member, Wallet, Psbt) {
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member(label, 0, 0x61, &policy);
        let mut b = member(label, 1, 0x62, &policy);
        b.context = a.context.clone();
        for m in [&mut a, &mut b] {
            for seat in 0..2 {
                m.joins.insert(
                    seat,
                    (
                        SecretKey::from_slice(&[0x11 + seat; 32])
                            .unwrap()
                            .x_only_public_key(&Secp256k1::new())
                            .0,
                        vec![],
                    ),
                );
            }
        }
        let (wallet, psbt) = coin(&policy);
        bind_pair(&mut a, &mut b);
        (a, b, wallet, psbt)
    }

    fn fixed_approval_events(member: &mut Member, txid: Txid) -> Vec<Vec<u8>> {
        let originals=member.ledger.retained_artifacts(&txid).unwrap().into_iter().filter(|a| {
            let opened=crate::envelope::open::open_seal(&member.stream,&member.identity.wallet_id,&a.seal_json).unwrap();
            opened.author==member.seal.public() && matches!(opened.payload,Payload::FixedSigning{ref body,..} if crate::motion::sign_protocol::Approval::decode(body).is_ok())
        }).collect::<Vec<_>>();
        originals
            .into_iter()
            .map(|a| {
                crate::envelope::build::wrap_retained_seal(
                    &member.stream,
                    &member.publisher,
                    &member.identity.wallet_id,
                    &a.seal_json,
                    NOW,
                    &mut member.runtime,
                )
                .unwrap()
                .event
            })
            .collect()
    }

    struct Coins(Vec<ResolvedInput>);
    impl WalletView for Coins {
        fn resolve(&self, outpoint: &OutPoint) -> Option<ResolvedInput> {
            self.0
                .iter()
                .find(|coin| coin.outpoint == *outpoint)
                .cloned()
        }
    }

    #[test]
    fn twenty_members_complete_after_nine_sessions_exceed_the_old_approval_page() {
        const N: usize = 20;
        const PROPOSERS: usize = 9;
        fn endpoints(m: &mut [Member], from: usize, to: usize) -> (&Member, &mut Member) {
            assert_ne!(from, to);
            if from < to {
                let (a, b) = m.split_at_mut(to);
                (&a[from], &mut b[0])
            } else {
                let (a, b) = m.split_at_mut(from);
                (&b[0], &mut a[to])
            }
        }
        let policy = RangedMusig2::new(
            Network::Regtest,
            (0..N)
                .map(|seat| account(0x61 + seat as u8).cosigner())
                .collect(),
        )
        .unwrap();
        let mut members = (0..N)
            .map(|seat| member("wide-concurrent", seat as u8, 0x61 + seat as u8, &policy))
            .collect::<Vec<_>>();
        let mut observer = member("wide-observer", 19, 0x74, &policy);
        let context = members[0].context.clone();
        for m in members.iter_mut().chain(std::iter::once(&mut observer)) {
            m.context = context.clone();
            m.ledger.select_proposal_policy(CONFIGURATION).unwrap();
        }
        let (wallet, psbt) = coin(&policy);
        let txid = psbt.unsigned_tx.compute_txid();
        // Each proposer gets disjoint, owner-authenticated supply. No signer
        // receives another session until all nine roots have been fixed.
        for proposer in 0..PROPOSERS {
            for owner in 0..N {
                if owner == proposer {
                    continue;
                }
                let id = members[owner]
                    .fixed_publish_window(proposer as u8, NOW)
                    .unwrap_or_else(|e| panic!("offer from {owner} to {proposer}: {e:?}"));
                let events = members[owner]
                    .ledger
                    .owed_nonce_windows()
                    .unwrap()
                    .into_iter()
                    .filter(|r| {
                        members[owner]
                            .ledger
                            .fixed_offer_window(&r.event_id)
                            .unwrap()
                            == Some(id)
                    })
                    .map(|r| r.event_json)
                    .collect::<Vec<_>>();
                let (from, to) = endpoints(&mut members, owner, proposer);
                pump_signing_events(from, to, &wallet, &events);
                to.fixed_promote_ready_offers(19).unwrap();
            }
        }
        for member in members.iter_mut().take(PROPOSERS) {
            let review = member
                .review_payment_at(&wallet, &psbt.serialize(), "wide sessions", NOW)
                .unwrap();
            member
                .commit_approval(&wallet, &Live, &review, NOW)
                .unwrap();
        }
        let roots = (0..PROPOSERS)
            .map(|seat| {
                members[seat]
                    .ledger
                    .owed()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.txid == Some(txid))
                    .map(|r| r.event_json)
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        for (proposer, events) in roots.iter().enumerate() {
            for seat in 0..N {
                if seat == proposer {
                    continue;
                }
                let (from, to) = endpoints(&mut members, proposer, seat);
                for event in events {
                    pump_signing_events(from, to, &wallet, std::slice::from_ref(event));
                    to.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
                }
            }
            for event in events {
                pump_signing_events(
                    &members[proposer],
                    &mut observer,
                    &wallet,
                    std::slice::from_ref(event),
                );
                observer
                    .fixed_test_finish_public_inbox(&wallet, NOW)
                    .unwrap();
            }
        }
        assert_eq!(
            observer
                .ledger
                .fixed_session_proposers(&txid)
                .unwrap()
                .len(),
            PROPOSERS
        );
        eprintln!("Wide fixed sessions: nine roots retained by all 20 members");
        // Approve each non-proposer once, then let ordinary scheduling sign
        // every fixed session. Contributions stay isolated until all are saved.
        let mut bundles = Vec::new();
        for (seat, m) in members.iter_mut().enumerate() {
            if seat >= PROPOSERS {
                let review = m.review_motion(&wallet, &txid).unwrap();
                match m.commit_approval(&wallet, &Live, &review, NOW) {
                    Ok(_) => {}
                    Err(SpendError::StaleChain) => {
                        // Large batches on slow storage may outlast the fresh
                        // evidence lease after F1. Keep the single approval;
                        // the ordinary turns below supply fresh evidence.
                        assert!(
                            m.approval_saved_for_review(&review).unwrap(),
                            "a progress-only freshness wait must retain this exact consent"
                        );
                    }
                    Err(error) => panic!("approval at seat {seat}: {error:?}"),
                }
            }
            let expected = PROPOSERS - usize::from(seat < PROPOSERS);
            for _ in 0..PROPOSERS * 4 {
                m.ledger.musig2_chain_checked(txid, true);
                m.fixed_progress_pending(&wallet, NOW).unwrap();
                if m.ledger
                    .fixed_test_journal()
                    .fixed_acts
                    .acts
                    .values()
                    .filter(|a| a.txid == txid.to_byte_array() && a.publication.is_some())
                    .count()
                    == expected
                {
                    break;
                }
            }
            let events = fixed_approval_events(m, txid);
            assert_eq!(
                events.len(),
                expected,
                "seat {seat} must cover all sessions without another approval"
            );
            assert!(m
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_none());
            bundles.push(events);
            if seat % 5 == 4 {
                eprintln!(
                    "Wide fixed sessions: signatures saved by {} members",
                    seat + 1
                );
            }
        }
        for (seat, events) in bundles.iter().enumerate() {
            for event in events {
                pump_signing_events(
                    &members[seat],
                    &mut observer,
                    &wallet,
                    std::slice::from_ref(event),
                );
                observer
                    .fixed_test_finish_public_inbox(&wallet, NOW)
                    .unwrap();
            }
            if seat == 18 {
                assert!(
                    observer
                        .ledger
                        .fixed_payment(&txid)
                        .unwrap()
                        .is_none_or(|p| p.completion.is_none()),
                    "all sessions still need seat 19"
                );
                let count: u64 = observer
                    .ledger
                    .connection()
                    .query_row(
                        "SELECT COUNT(*) FROM fixed_inbox_slots WHERE kind=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    count, 162,
                    "the high-seat approval starts beyond the former shared page"
                );
                eprintln!(
                    "Wide fixed sessions: 162 valid approvals retained; delivering seat 19 last"
                );
            }
        }
        for _ in 0..PROPOSERS * 2 {
            observer
                .fixed_test_finish_public_inbox(&wallet, NOW)
                .unwrap();
            if observer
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
        assert!(observer
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        let stored = observer.ledger.motion(&txid).unwrap().unwrap();
        let held = observer.musig2_hold(&wallet, &stored.psbt, &txid).unwrap();
        assert!(held.complete());
        held.verify_final_transaction(&Member::extract_musig2_tx(&held.psbt).unwrap(),
        )
        .unwrap();
        assert!(
            !observer.musig2_status(&txid).unwrap().unwrap().approved,
            "public signatures do not invent the observer's approval"
        );
    }

    #[test]
    fn reseed_reads_only_due_offers_and_drops_unusable_windows_whatever_their_state() {
        use crate::table::{nonce_marker, nonce_windows, pump::reseed_outbox_at};
        let (_a, mut b, _wallet, _) = bootstrap_pair("reseed-due-offers");
        let backed_off = b.fixed_publish_window(0, NOW).unwrap();
        let refused = b.fixed_publish_window(0, NOW).unwrap();
        assert_ne!(backed_off, refused);
        let rows = b.ledger.owed_nonce_windows().unwrap();
        let row_of = |window: [u8; 16]| {
            rows.iter()
                .find(|r| b.ledger.fixed_offer_window(&r.event_id).unwrap() == Some(window))
                .unwrap()
                .event_id
        };
        let (backed_off_id, refused_id) = (row_of(backed_off), row_of(refused));
        let relays = b.courier.relay_count();
        assert!(relays >= 1);
        // One offer waits out a back-off at every relay; every relay refused
        // the other, so it is never due again.
        for relay in 0..relays {
            for (id, state, deadline) in [
                (backed_off_id, "pending", NOW + 100),
                (refused_id, "blocked", 0),
            ] {
                b.ledger.connection().execute(
                    "INSERT OR REPLACE INTO outbox_attempts(event_id,relay,state,deadline,failures,reason) VALUES(?1,?2,?3,?4,1,NULL)",
                    rusqlite::params![id.as_slice(), relay, state, deadline],
                ).unwrap();
            }
        }
        let resident = |b: &Member, id: &[u8; 32]| b.courier.publication_events().contains(id);
        b.courier.retire_proposal(&backed_off_id);
        b.courier.retire_proposal(&refused_id);
        let hash = b.relay_list_hash;
        reseed_outbox_at(&b.ledger, &mut b.courier, Plane::Table, &hash, NOW).unwrap();
        assert!(!resident(&b, &backed_off_id), "not due yet: left on disk");
        assert!(!resident(&b, &refused_id));
        // A relay's late answer still finds an offer waiting on disk.
        assert_eq!(
            b.ledger.late_receipt_row(&backed_off_id).unwrap(),
            Some((hash, 0))
        );
        assert_eq!(b.ledger.late_receipt_row(&[7; 32]).unwrap(), None);
        // The store's own reading, with rows in memory left out by ID.
        assert!(b
            .ledger
            .due_unpaid_outbox(NOW + 100, &[backed_off_id], relays)
            .unwrap()
            .is_empty());
        assert_eq!(
            b.ledger.due_unpaid_outbox(NOW + 100, &[[7; 32]], relays).unwrap(),
            vec![backed_off_id]
        );
        reseed_outbox_at(&b.ledger, &mut b.courier, Plane::Table, &hash, NOW + 100).unwrap();
        assert!(resident(&b, &backed_off_id), "due: loaded");
        assert!(!resident(&b, &refused_id), "refused everywhere: never due");
        // Once its window is retired, the refused offer leaves the outbox at
        // the next reseed although it is never due.
        let scope = b.ledger.nonce_windows().unwrap().windows[&refused]
            .descriptor
            .scope
            .clone();
        nonce_windows::retire(
            &mut b.ledger,
            nonce_marker::installed().unwrap().as_ref(),
            refused,
            &scope,
        )
        .unwrap();
        let owed = |b: &Member| {
            b.ledger
                .owed_nonce_windows()
                .unwrap()
                .iter()
                .map(|r| r.event_id)
                .collect::<Vec<_>>()
        };
        assert!(owed(&b).contains(&refused_id), "retiring leaves the row");
        assert_eq!(b.ledger.unusable_nonce_window_rows().unwrap(), vec![refused_id]);
        reseed_outbox_at(&b.ledger, &mut b.courier, Plane::Table, &hash, NOW + 101).unwrap();
        assert!(!owed(&b).contains(&refused_id));
        assert!(owed(&b).contains(&backed_off_id));
        assert!(b.ledger.unusable_nonce_window_rows().unwrap().is_empty());
    }

    #[test]
    fn fixed_nonce_offers_cross_the_real_member_intake_and_keep_their_owner_scope() {
        let (mut a, mut b, wallet, _) = bootstrap_pair("fixed-offers");
        let window = b.fixed_publish_window(0, NOW).unwrap();
        let outgoing = b.ledger.owed_nonce_windows().unwrap();
        let row = outgoing
            .iter()
            .find(|row| b.ledger.fixed_offer_window(&row.event_id).unwrap() == Some(window))
            .unwrap();
        assert!(b.proposal_send_allowed(&row.event_id, NOW).unwrap());
        let turn = pump_signing_events(&b, &mut a, &wallet, &[row.event_json.clone()]);
        assert_eq!((turn.unopened.forged, turn.unopened.malformed), (0, 0));
        assert_eq!(a.fixed_promote_ready_offers(19).unwrap(), Some(1));
        let held = a.ledger.fixed_held_offers().unwrap();
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].0, 1);
        assert_eq!(held[0].1.descriptor.id(), window);
        assert_eq!(held[0].2, u32::MAX);
        assert!(a.ledger.motion(&Txid::all_zeros()).unwrap().is_none());
    }

    #[test]
    fn fixed_manifest_intake_rechecks_the_payment_and_proposer_without_granting_approval() {
        use crate::motion::{
            nonce_selection,
            sign_protocol::{Fragment, Proposal},
            signing_context::Secret,
        };
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-manifest");
        b.fixed_publish_window(0, NOW).unwrap();
        let rows = b.ledger.owed_nonce_windows().unwrap();
        pump_signing_events(
            &b,
            &mut a,
            &wallet,
            &rows.into_iter().map(|r| r.event_json).collect::<Vec<_>>(),
        );
        a.fixed_promote_ready_offers(19).unwrap();
        let context = a.fixed_context(&wallet, &psbt.serialize(), 0).unwrap();
        let selected =
            nonce_selection::select(context.profile(), &a.ledger.fixed_held_offers().unwrap())
                .unwrap()
                .unwrap();
        let txid = psbt.unsigned_tx.compute_txid();
        let header = Header {
            txid,
            proposer_slot: 0,
            memo: String::new(),
            replaces: None,
        };
        let origin = a.original_terms_for_preparation(&header, NOW).unwrap();
        let checked = context
            .propose(
                Proposal {
                    proposer: 0,
                    psbt: psbt.serialize(),
                    origin_stamp: origin.proof,
                    memo: String::new(),
                    replaces: None,
                },
                selected.offers,
                selected.groups,
                Secret::Musig2(&a.account.software_key().unwrap().private_key),
                &mut a.runtime,
            )
            .unwrap();
        let before = b.ledger.nonce_windows().unwrap();
        for f in Fragment::split(0, &checked.manifest().encode().unwrap()).unwrap() {
            let packet = a
                .mint(
                    &Payload::FixedSigning {
                        wallet_id: a.identity.wallet_id,
                        unsigned_txid: txid,
                        body: f.encode().unwrap(),
                    },
                    NOW,
                )
                .unwrap();
            pump_signing_events(&a, &mut b, &wallet, &[packet.event]);
        }
        let slot = b.ledger.fixed_ready_objects(19, 20).unwrap()[0];
        let (held, _) = b.fixed_verified_manifest(&wallet, slot, NOW).unwrap();
        assert_eq!(held.id(), checked.id());
        assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(b.ledger.nonce_windows().unwrap(), before);
        let mut bad = checked.manifest().clone();
        bad.groups[0].inputs[0].proposer_partial[0] ^= 1;
        for f in Fragment::split(0, &bad.encode().unwrap()).unwrap() {
            let packet = a
                .mint(
                    &Payload::FixedSigning {
                        wallet_id: a.identity.wallet_id,
                        unsigned_txid: txid,
                        body: f.encode().unwrap(),
                    },
                    NOW,
                )
                .unwrap();
            pump_signing_events(&a, &mut b, &wallet, &[packet.event]);
        }
        b.ledger.fixed_inbox_outcome(slot, true).unwrap();
        let other = b.ledger.fixed_ready_objects(19, 20).unwrap()[0];
        assert!(b.fixed_verified_manifest(&wallet, other, NOW).is_err());
        assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(b.ledger.nonce_windows().unwrap(), before);
    }

    #[test]
    fn fixed_member_payment_completes_with_one_approval_each() {
        use crate::motion::nonce_window::Scheme::Musig2;
        for proposer in [0u8, 1] {
            let (mut m0, mut m1, wallet, psbt) =
                bootstrap_pair(&format!("fixed-member-spend-{proposer}"));
            let (a, b) = if proposer == 0 {
                (&mut m0, &mut m1)
            } else {
                (&mut m1, &mut m0)
            };
            b.fixed_publish_window(proposer, NOW).unwrap();
            let events = b
                .ledger
                .owed_nonce_windows()
                .unwrap()
                .into_iter()
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            pump_signing_events(b, a, &wallet, &events);
            a.fixed_promote_ready_offers(19).unwrap();
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "fixed", NOW)
                .unwrap();
            let txid = review.txid();
            let proposer_token = a.review_authority_id(&review);
            assert!(!a
                .retained_approval_material(&wallet, &txid, proposer_token)
                .unwrap());
            a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
            assert!(a.ledger.fixed_has_consumption(&txid).unwrap());
            let status = a.musig2_status(&txid).unwrap().unwrap();
            assert!(status.approved && status.signature_saved);
            assert_eq!(
                status.state,
                super::super::musig2_status::Musig2State::WaitingForSignatures
            );
            a.index_verified_proposal(&wallet, &txid, None).unwrap();
            assert_eq!(a.proposal_summary(&txid).unwrap().unwrap().signatures, 1);

            assert!(a
                .retained_approval_material(&wallet, &txid, proposer_token)
                .unwrap());
            let saved_nonce_state = a.ledger.nonce_windows().unwrap();
            a.ledger.pause_dispatch(&txid, [91; 32]).unwrap();
            let paused = a.review_motion(&wallet, &txid).unwrap();
            let resume_id = [92; 32];
            a.resume_motion_with_operation(&wallet, &Live, &paused, None, resume_id, NOW)
                .unwrap();
            assert!(a
                .retained_resume_completion(&txid, &resume_id, &a.review_authority_id(&paused))
                .unwrap());
            let resumed = a.ledger.signing_delivery_episode(&txid).unwrap().unwrap();
            a.resume_motion_with_operation(&wallet, &Live, &paused, None, resume_id, NOW + 1)
                .unwrap();
            assert_eq!(
                a.ledger.signing_delivery_episode(&txid).unwrap(),
                Some(resumed),
                "replaying the same resume receipt must not rearm its delivery deadline"
            );
            assert_eq!(a.ledger.nonce_windows().unwrap(), saved_nonce_state);

            pump_signing_outbox(a, b, &wallet);
            let slot = b.ledger.fixed_ready_objects(19, 20).unwrap()[0];
            b.fixed_admit_manifest(&wallet, slot, NOW).unwrap();
            assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());

            let review = b.review_motion(&wallet, &txid).unwrap();
            let approval_token = b.review_authority_id(&review);
            let contribution_rows = b.proposal_contributions(&wallet, &txid).unwrap();
            assert_eq!(
                contribution_rows.iter().find(|r| r.0 == proposer),
                Some(&(proposer, true, true))
            );
            assert_eq!(
                contribution_rows.iter().find(|r| r.0 == b.identity.my_slot),
                Some(&(b.identity.my_slot, true, false))
            );
            assert_eq!(
                b.motion_state(&wallet, &Live, &txid)
                    .unwrap()
                    .snapshot
                    .unwrap()
                    .phase,
                crate::motion::phase::Phase::ReviewRequired
            );

            assert!(!b
                .retained_approval_material(&wallet, &txid, approval_token)
                .unwrap());
            let receipt = b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
            assert_eq!(receipt.signatures, 2);
            assert!(b
                .ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some());
            assert!(b
                .retained_approval_material(&wallet, &txid, approval_token)
                .unwrap());
            assert!(!b
                .retained_approval_material(&wallet, &txid, [0; 32])
                .unwrap());
            let mut other_incarnation = review.clone();
            other_incarnation.incarnation += 1;
            assert!(!b
                .retained_approval_material(
                    &wallet,
                    &txid,
                    b.review_authority_id(&other_incarnation)
                )
                .unwrap());
            let saved_windows = b.ledger.nonce_windows().unwrap();
            let saved_originals = b.ledger.owed().unwrap();
            assert_eq!(
                b.commit_approval(&wallet, &Live, &review, NOW)
                    .unwrap()
                    .signatures,
                2
            );
            assert_eq!(b.ledger.nonce_windows().unwrap(), saved_windows);
            assert_eq!(b.ledger.owed().unwrap(), saved_originals);

            // Send only the approval, proving the proposer independently
            // aggregates it instead of accepting a peer's completion claim.
            let events = fixed_approval_events(b, txid);
            pump_signing_events(b, a, &wallet, &events);
            let checked = a.fixed_held_session(&wallet, &txid).unwrap().unwrap();
            assert!(
                a.fixed_complete_session(&wallet, &checked, NOW)
                    .unwrap()
                    .complete
            );
            let a_psbt = a.ledger.motion(&txid).unwrap().unwrap().psbt;
            let b_psbt = b.ledger.motion(&txid).unwrap().unwrap().psbt;
            assert_eq!(a_psbt, b_psbt);
            assert!(a.musig2_hold(&wallet, &a_psbt, &txid).unwrap().complete());
            assert!(
                a.ledger
                    .proposal_lifecycle(&txid)
                    .unwrap()
                    .unwrap()
                    .quorum_complete
            );
            for member in [a, b] {
                member
                    .index_verified_proposal(&wallet, &txid, None)
                    .unwrap();
                assert_eq!(
                    member.proposal_contributions(&wallet, &txid).unwrap(),
                    vec![(0, true, true), (1, true, true)]
                );

                let status = member.musig2_status(&txid).unwrap().unwrap();
                assert_eq!(
                    status.state,
                    super::super::musig2_status::Musig2State::Complete
                );
                let snapshot = member
                    .motion_state(&wallet, &Live, &txid)
                    .unwrap()
                    .snapshot
                    .unwrap();
                assert_eq!(snapshot.signatures, 2);
                assert!(snapshot.signed_by_me);
                assert_eq!(
                    member.proposal_summary(&txid).unwrap().unwrap().signatures,
                    2
                );
                let candidate = member
                    .prepare_threshold_dispatch(&wallet, &Live, Musig2, &txid, NOW)
                    .unwrap()
                    .unwrap();
                member.ledger.pause_dispatch(&txid, [93; 32]).unwrap();
                assert!(member
                    .begin_threshold_dispatch(&wallet, &Live, candidate, NOW)
                    .unwrap()
                    .is_none());
                let review = member.review_motion(&wallet, &txid).unwrap();
                member
                    .resume_motion(&wallet, &Live, &review, None, NOW)
                    .unwrap();
                let dispatch = member
                    .begin_broadcast_dispatch(&wallet, &Live, &txid, NOW)
                    .unwrap()
                    .unwrap();
                let ordinal = dispatch.attempt_ordinal();
                let sent = dispatch.send(&Live);
                member
                    .record_broadcast_result(&txid, ordinal, sent)
                    .unwrap();
                assert!(
                    member
                        .begin_broadcast_dispatch(&wallet, &Live, &txid, NOW)
                        .unwrap()
                        .is_none(),
                    "dispatch retry is paced"
                );
            }
        }
    }

    #[test]
    fn a_reserved_fixed_approval_arrives_when_optional_work_is_full() {
        use crate::motion::sign_protocol::{Approval, Contribution};
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-input-reserve");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "reserved input", NOW)
            .unwrap();
        let txid = review.txid();
        a.fixed_commit_proposer(&wallet, &Live, &review, None, NOW)
            .unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let review = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        let event = fixed_approval_events(&mut b, txid).remove(0);
        let json: serde_json::Value = serde_json::from_slice(&event).unwrap();
        let opened = crate::envelope::open::open_wrap(
            &b.stream,
            &b.identity.wallet_id,
            json["content"].as_str().unwrap(),
        )
        .unwrap();
        let Payload::FixedSigning { body, .. } = opened.payload else {
            panic!("approval");
        };
        let genuine = (body, event);
        let initial = a.ledger.fixed_input_future().unwrap();
        assert!(initial > 0);
        let mut noisy = Vec::new();
        for n in 10..18 {
            let body = Approval {
                manifest: [n; 32],
                author: 1,
                contributions: vec![Contribution {
                    group: 3,
                    partials: vec![[1; 32]],
                }],
            }
            .encode()
            .unwrap();
            noisy.push(
                b.mint(
                    &Payload::FixedSigning {
                        wallet_id: b.identity.wallet_id,
                        unsigned_txid: txid,
                        body,
                    },
                    NOW,
                )
                .unwrap()
                .event,
            );
        }
        pump_signing_events(&b, &mut a, &wallet, &noisy);
        let full = Approval {
            manifest: [19; 32],
            author: 1,
            contributions: vec![Contribution {
                group: 3,
                partials: vec![[1; 32]],
            }],
        }
        .encode()
        .unwrap();
        let packet = b
            .mint(
                &Payload::FixedSigning {
                    wallet_id: b.identity.wallet_id,
                    unsigned_txid: txid,
                    body: full,
                },
                NOW,
            )
            .unwrap();
        assert_eq!(
            pump_signing_events(&b, &mut a, &wallet, &[packet.event])
                .refused
                .pending_capacity,
            1
        );
        // Simulate previously admitted table pressure at the optional ceiling.
        // The promised input must not ask for another optional allocation.
        a.ledger
            .connection()
            .execute(
                "INSERT INTO peer_sql_charges(id,owner,bytes) VALUES(?1,0,?2)",
                rusqlite::params![[241u8; 32].as_slice(), 56i64 * 1024 * 1024],
            )
            .unwrap();
        assert!(a.ledger.preflight_optional_sql(1).is_err());
        let turn = pump_signing_events(&b, &mut a, &wallet, &[genuine.1]);
        assert_eq!(turn.refused.pending_capacity, 0);
        assert!(a.ledger.fixed_input_future().unwrap() < initial);
        let manifest = Approval::decode(&genuine.0).unwrap().manifest;
        let slot = a
            .ledger
            .fixed_payment_objects(&txid, 1)
            .unwrap()
            .into_iter()
            .find(|slot| {
                Approval::decode(&a.ledger.fixed_read_object(*slot).unwrap().body)
                    .unwrap()
                    .manifest
                    == manifest
            })
            .unwrap();
        a.ledger.fixed_inbox_outcome(slot, false).unwrap();
        assert_eq!(
            a.ledger.fixed_input_future().unwrap(),
            initial,
            "lost SQL cannot lose the protected reservation"
        );
        let replay = b
            .mint(
                &Payload::FixedSigning {
                    wallet_id: b.identity.wallet_id,
                    unsigned_txid: txid,
                    body: genuine.0,
                },
                NOW + 1,
            )
            .unwrap();
        assert_eq!(
            pump_signing_events(&b, &mut a, &wallet, &[replay.event])
                .refused
                .pending_capacity,
            0
        );
        a.ledger
            .connection()
            .execute(
                "DELETE FROM peer_sql_charges WHERE id=?1",
                [[241u8; 32].as_slice()],
            )
            .unwrap();
        let checked = a.fixed_held_session(&wallet, &txid).unwrap().unwrap();
        assert!(
            a.fixed_complete_session(&wallet, &checked, NOW)
                .unwrap()
                .complete
        );
    }

    #[test]
    fn fixed_capacity_refusal_never_saves_approval_or_consumes_nonces() {
        let (mut a, _, wallet, psbt) = bootstrap_pair("fixed-capacity-refusal");
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "capacity", NOW)
            .unwrap();
        let txid = review.txid();
        let windows = a.ledger.nonce_windows().unwrap();
        a.ledger.signing_limits.quota = 1024 * 1024;
        assert!(a.commit_approval(&wallet, &Live, &review, NOW).is_err());
        assert!(a.ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(a.ledger.nonce_windows().unwrap(), windows);
        assert!(!a.ledger.fixed_has_consumption(&txid).unwrap());
        assert!(a
            .ledger
            .owed()
            .unwrap()
            .iter()
            .all(|r| r.txid != Some(txid)));
        // Restoring capacity allows the same explicit approval to be saved;
        // waiting for offers is independent from reserving its finish path.
        a.ledger.signing_limits = crate::store::signing_blobs::Limits::PRODUCTION;
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        assert!(a.ledger.exact_authorization(&txid).unwrap().is_some());
        assert_eq!(a.ledger.nonce_windows().unwrap(), windows);
    }

    #[test]
    fn discarded_unapproved_fixed_drafts_return_their_capacity() {
        let (mut a, _, base_wallet, base) = bootstrap_pair("fixed-discard-capacity");
        a.ledger.signing_limits.quota = 1024 * 1024;
        for index in 0..34u8 {
            let mut coin = base_wallet.0.clone();
            coin.outpoint.txid = Txid::from_byte_array([index + 90; 32]);
            let wallet = Wallet(coin.clone());
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "discard capacity", NOW)
                .unwrap();
            let txid = review.txid();
            assert!(a.commit_approval(&wallet, &Live, &review, NOW).is_err());
            assert!(a.ledger.exact_authorization(&txid).unwrap().is_none());
            let payment = a.ledger.fixed_payment(&txid).unwrap().unwrap();
            let incarnation = a
                .ledger
                .proposal_lifecycle(&txid)
                .unwrap()
                .unwrap()
                .incarnation;
            a.ledger
                .discard_private_preparation(&txid, incarnation)
                .unwrap();
            assert!(
                a.ledger.fixed_payment(&txid).unwrap().is_none(),
                "discarded draft {index} retains a payment reservation"
            );
            assert!(a.ledger.fixed_capacity(&txid).unwrap().is_none());
            assert_eq!(
                a.ledger.fixed_test_journal().admission.local_actions[&payment.owner].active_bytes,
                0
            );
            assert!(a.ledger.motion(&txid).unwrap().is_none());
            assert!(a.ledger.nonce_windows().unwrap().windows.is_empty());
        }
        a.ledger.signing_limits = crate::store::signing_blobs::Limits::PRODUCTION;
        let review = a
            .review_payment_at(&base_wallet, &base.serialize(), "still usable", NOW)
            .unwrap();
        a.commit_approval(&base_wallet, &Live, &review, NOW)
            .unwrap();
        let txid = review.txid();
        let before = a.ledger.fixed_test_journal().fixed_acts;
        let incarnation = a
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .incarnation;
        assert_eq!(
            a.ledger.discard_private_preparation(&txid, incarnation),
            Err(crate::store::orderings::LedgerError::ProposalIneligible)
        );
        assert_eq!(a.ledger.fixed_test_journal().fixed_acts, before);
    }

    #[test]
    fn closed_fixed_payments_do_not_use_up_active_signing_capacity() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("fixed-closed-lifetime");
        for _ in 0..2 {
            b.fixed_publish_window(0, NOW).unwrap();
        }
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        for _ in 0..2 {
            a.fixed_promote_ready_offers(19).unwrap();
        }
        let mut saved = Vec::new();
        for index in 0..34u8 {
            let mut coin = base_wallet.0.clone();
            coin.outpoint.txid = Txid::from_byte_array([index + 140; 32]);
            let wallet = Wallet(coin.clone());
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "closed lifetime", NOW)
                .unwrap();
            let txid = review.txid();
            a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
            let published = a
                .fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap();
            let rows = a
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            pump_signing_events(&a, &mut b, &wallet, &rows);
            b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
            let peer = b.review_motion(&wallet, &txid).unwrap();
            b.decline_motion(&wallet, &peer, [index + 1; 32], NOW)
                .unwrap();
            let declines = b
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            pump_signing_events(&b, &mut a, &wallet, &declines);
            assert!(a.ledger.fixed_work_closed(&txid).unwrap());
            a.fixed_progress_pending(&wallet, NOW).unwrap();
            assert!(a.ledger.fixed_pending_payment(None).unwrap().is_none());
            assert_eq!(a.ledger.fixed_input_future().unwrap(), 0);
            let state = a.ledger.fixed_test_journal();
            assert_eq!(state.fixed_acts.closed.len(), usize::from(index) + 1);
            assert_eq!(
                state.fixed_acts.reserved,
                (usize::from(index) + 1) * crate::store::fixed_capacity::FRAME
            );
            let payment = a.ledger.fixed_payment(&txid).unwrap().unwrap();
            assert_eq!(
                state.admission.local_actions[&payment.owner].active_bytes,
                0
            );
            saved.push((wallet, txid, published));
        }
        a.ledger.checkpoint_journal_for_test().unwrap();
        let db = std::path::PathBuf::from(a.ledger.connection().path().unwrap());
        let layout = StoreLayout::beside(db.parent().unwrap(), "member");
        let spare = StoreLayout::beside(db.parent().unwrap(), "spare");
        drop(std::mem::replace(
            &mut a.ledger,
            crate::store::orderings::Ledger::open(&spare, &mut super::super::OsEntropy).unwrap(),
        ));
        a.ledger =
            crate::store::orderings::Ledger::open(&layout, &mut super::super::OsEntropy).unwrap();
        for (wallet, txid, bytes) in saved {
            assert_eq!(
                a.fixed_held_session(&wallet, &txid)
                    .unwrap()
                    .unwrap()
                    .manifest()
                    .encode()
                    .unwrap(),
                bytes
            );
            assert!(a.ledger.fixed_work_closed(&txid).unwrap());
        }
        assert!(a.ledger.fixed_pending_payment(None).unwrap().is_none());
    }

    #[test]
    fn fixed_completed_payments_do_not_use_up_the_active_signing_limit() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("fixed-lifetime");
        for _ in 0..2 {
            b.fixed_publish_window(0, NOW).unwrap();
        }
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        for _ in 0..2 {
            a.fixed_promote_ready_offers(19).unwrap();
        }
        for index in 0..34u8 {
            let mut coin = base_wallet.0.clone();
            coin.outpoint.txid = Txid::from_byte_array([index + 70; 32]);
            let wallet = Wallet(coin.clone());
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "lifetime", NOW)
                .unwrap();
            let txid = review.txid();
            a.fixed_commit_proposer(&wallet, &Live, &review, None, NOW)
                .unwrap();
            let outgoing = a
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            pump_signing_events(&a, &mut b, &wallet, &outgoing);
            b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
            let review = b.review_motion(&wallet, &txid).unwrap();
            b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
            assert!(
                b.ledger
                    .fixed_payment(&txid)
                    .unwrap()
                    .unwrap()
                    .private_work_retired
            );
            // Completion delivery alone is sufficient; old approval jobs have
            // been retired, while their original signatures remain retained.
            let final_event = b
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            assert_eq!(final_event.len(), 1);
            pump_signing_events(&b, &mut a, &wallet, &final_event);
            a.observe_proposal_chain(&txid, &review.inputs, &Live)
                .unwrap();
            a.fixed_progress_pending(&wallet, NOW).unwrap();
            for member in [&a, &b] {
                let state = member.ledger.fixed_test_journal();
                assert!(state.fixed_acts.acts.is_empty());
                assert!(
                    state.fixed_acts.capacity.is_empty(),
                    "completed payment {index} must return every unused child allowance"
                );
                assert!(
                    state.fixed_acts.proposers.entries.is_empty(),
                    "payment {index}, seat {}, lifecycle {:?}, payment {:?}",
                    member.identity.my_slot,
                    member.ledger.proposal_lifecycle(&txid).unwrap(),
                    member.ledger.fixed_payment(&txid).unwrap()
                );
                assert!(
                    member
                        .ledger
                        .fixed_payment(&txid)
                        .unwrap()
                        .unwrap()
                        .private_work_retired
                );
                assert!(member.ledger.fixed_has_consumption(&txid).unwrap());
                assert!(member
                    .ledger
                    .fixed_completion_delivery_projected(&txid)
                    .unwrap());
                assert_eq!(member.ledger.fixed_input_future().unwrap(), 0);
                let payment = member.ledger.fixed_payment(&txid).unwrap().unwrap();
                assert_eq!(
                    state.admission.local_actions[&payment.owner].active_bytes, 0,
                    "completed payment retains its outgoing growth allowance"
                );
                assert_eq!(
                    payment.remaining,
                    crate::store::fixed_capacity::FRAME,
                    "only one public-repair control frame remains reserved"
                );
            }
        }
        assert_eq!(
            a.ledger
                .fixed_test_journal()
                .fixed_acts
                .proposers
                .bindings
                .len(),
            34
        );
        assert_eq!(b.ledger.fixed_test_journal().fixed_acts.bindings.len(), 34);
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

    /// A completed payment and the messages that carried it.
    struct Completed {
        txid: Txid,
        inputs: Vec<OutPoint>,
        wallet: Wallet,
        proposal: Vec<Vec<u8>>,
    }

    /// One MuSig2 payment from seat 0 on its own coin, proposed, approved and
    /// completed on both devices.
    fn complete_payment(
        a: &mut Member,
        b: &mut Member,
        base_wallet: &Wallet,
        base: &Psbt,
        index: u16,
    ) -> Completed {
        let mut coin = base_wallet.0.clone();
        let mut id = [0x5a; 32];
        id[..2].copy_from_slice(&index.to_be_bytes());
        coin.outpoint.txid = Txid::from_byte_array(id);
        let wallet = Wallet(coin.clone());
        let mut psbt = base.clone();
        psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "lifetime", NOW)
            .unwrap();
        let txid = review.txid();
        a.fixed_commit_proposer(&wallet, &Live, &review, None, NOW)
            .unwrap_or_else(|e| panic!("payment {index}: the proposer could not approve: {e:?}"));
        let proposal = a
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        let turn = pump_signing_events(a, b, &wallet, &proposal);
        assert_eq!(
            turn.refused,
            Default::default(),
            "payment {index}: the other device refused the proposer's payment"
        );
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let approval = b.review_motion(&wallet, &txid).unwrap_or_else(|e| {
            panic!("payment {index}: the other device holds no reviewable payment: {e:?}")
        });
        b.commit_approval(&wallet, &Live, &approval, NOW).unwrap();
        let completion = b
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(b, a, &wallet, &completion);
        a.observe_proposal_chain(&txid, &review.inputs, &Live)
            .unwrap();
        a.fixed_progress_pending(&wallet, NOW).unwrap();
        for member in [&*a, &*b] {
            assert!(
                member
                    .ledger
                    .fixed_payment(&txid)
                    .unwrap()
                    .unwrap()
                    .completion
                    .is_some(),
                "payment {index} did not complete on seat {}",
                member.identity.my_slot
            );
        }
        Completed {
            txid,
            inputs: review.inputs.clone(),
            wallet,
            proposal,
        }
    }

    /// One payment, completed, then seen six blocks deep by both devices.
    fn complete_and_settle(
        a: &mut Member,
        b: &mut Member,
        base_wallet: &Wallet,
        base: &Psbt,
        index: u16,
    ) -> Txid {
        let paid = complete_payment(a, b, base_wallet, base, index);
        for member in [a, b] {
            member
                .observe_proposal_chain(&paid.txid, &paid.inputs, &Deep)
                .unwrap();
            member.maintain_proposals(NOW).unwrap();
        }
        paid.txid
    }

    /// D9: a device holding 32 approved payments that nobody finishes cannot
    /// approve a new one, and once it approved it cannot decline. A local
    /// stop, offered once a payment's delivery window is over, frees one place.
    /// The stopped payment sends nothing more, keeps its consent and consumed
    /// nonces, and is still recognised when the other member finishes it.
    #[test]
    fn a_local_stop_frees_a_stuck_payment_place_and_still_recognises_a_late_completion() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("local-stop");
        for _ in 0..2 {
            b.fixed_publish_window(0, NOW).unwrap();
        }
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        for _ in 0..2 {
            a.fixed_promote_ready_offers(19).unwrap();
        }
        let coin = |index: u16| {
            let mut coin = base_wallet.0.clone();
            let mut id = [0x7c; 32];
            id[..2].copy_from_slice(&index.to_be_bytes());
            coin.outpoint.txid = Txid::from_byte_array(id);
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
            (Wallet(coin), psbt)
        };
        // Approve until this device's storage for unfinished payments is full.
        // For a proposer the per-payment storage promise binds before the
        // 32-payment place limit.
        let mut stuck = Vec::new();
        let mut refused = None;
        for index in 0..=32u16 {
            let (wallet, psbt) = coin(index);
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "stuck", NOW)
                .unwrap();
            let txid = review.txid();
            match a.commit_approval(&wallet, &Live, &review, NOW) {
                Ok(_) => {}
                Err(SpendError::Store(LedgerError::Capacity)) => {
                    refused = Some((wallet, psbt));
                    break;
                }
                Err(error) => panic!("payment {index}: {error:?}"),
            }
            assert!(
                a.ledger
                    .signing_delivery_episode(&txid)
                    .unwrap()
                    .is_some_and(|e| e.running()),
                "payment {index}: approval opens its delivery window"
            );
            let proposal = a
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            stuck.push((txid, wallet, proposal));
        }
        let (next_wallet, next_psbt) =
            refused.expect("unfinished payments must eventually fill this device");
        assert!(stuck.len() >= 2, "held {} before refusing", stuck.len());
        eprintln!(
            "D9: this proposer held {} unfinished payments before refusing another",
            stuck.len()
        );
        let (txid, wallet, proposal) = stuck.swap_remove(0);
        assert!(
            !a.proposal_decline_eligible(&txid).unwrap(),
            "decline is closed once this device approved"
        );
        // Offered only once the delivery window is over.
        assert!(!a.payment_work_stoppable(&txid, NOW).unwrap());
        assert!(matches!(
            a.stop_payment_work(&txid, NOW),
            Err(SpendError::Store(LedgerError::ProposalIneligible))
        ));
        let later = NOW + 901;
        assert!(a.payment_work_stoppable(&txid, later).unwrap());
        let windows = a.ledger.nonce_windows().unwrap();
        let consent = a.ledger.exact_authorization(&txid).unwrap();
        let outbox = a.ledger.owed().unwrap().len();
        a.stop_payment_work(&txid, later).unwrap();
        assert!(
            a.ledger.owed().unwrap().len() <= outbox,
            "a stop sends nothing"
        );
        a.maintain_proposals(later).unwrap();
        assert!(
            a.ledger
                .owed()
                .unwrap()
                .iter()
                .all(|r| r.txid != Some(txid)),
            "delivery and republication stop"
        );
        assert_eq!(
            a.ledger.nonce_windows().unwrap(),
            windows,
            "consumed nonces stay consumed"
        );
        assert_eq!(
            a.ledger.exact_authorization(&txid).unwrap(),
            consent,
            "consent stays"
        );
        assert!(
            a.ledger
                .proposal_lifecycle(&txid)
                .unwrap()
                .unwrap()
                .local_stopped
        );
        assert!(
            !a.payment_work_stoppable(&txid, later).unwrap(),
            "a stop is recorded once"
        );
        // The freed place takes a new approval.
        let review = a
            .review_payment_at(&next_wallet, &next_psbt.serialize(), "next", later)
            .unwrap();
        a.commit_approval(&next_wallet, &Live, &review, later)
            .unwrap();
        // The other member finishes the stopped payment; this device still
        // recognises the completion.
        pump_signing_events(&a, &mut b, &wallet, &proposal);
        b.fixed_test_finish_public_inbox(&wallet, later).unwrap();
        let approval = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &approval, later).unwrap();
        let completion = b
            .ledger
            .owed()
            .unwrap()
            .into_iter()
            .filter(|r| r.txid == Some(txid))
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &completion);
        a.fixed_test_finish_public_inbox(&wallet, later).unwrap();
        assert!(
            a.ledger
                .fixed_payment(&txid)
                .unwrap()
                .unwrap()
                .completion
                .is_some(),
            "the late completion is recognised"
        );
        let stored = a.ledger.motion(&txid).unwrap().unwrap();
        assert!(a
            .musig2_hold(&wallet, &stored.psbt, &txid)
            .unwrap()
            .complete());
        assert_eq!(a.ledger.exact_authorization(&txid).unwrap(), consent);
    }

    /// Fresh outer wraps of every original this member retained for `txid`,
    /// so neither the outer-id cache nor a seen row can short-circuit them.
    fn rewrapped_originals(member: &mut Member, txid: Txid) -> Vec<Vec<u8>> {
        let originals = member.ledger.retained_artifacts(&txid).unwrap();
        originals
            .into_iter()
            .map(|a| {
                crate::envelope::build::wrap_retained_seal(
                    &member.stream,
                    &member.publisher,
                    &member.identity.wallet_id,
                    &a.seal_json,
                    NOW,
                    &mut member.runtime,
                )
                .unwrap()
                .event
            })
            .collect()
    }

    /// S17: once a payment settles, its messages are handled without storage or
    /// charge, local actions on it are refused, and the chain never reopens it,
    /// both before and after its cleanup turn.
    #[test]
    fn settled_payment_messages_are_handled_without_storage_or_charge() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("settled-refusal");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let paid = complete_payment(&mut a, &mut b, &base_wallet, &base, 0);
        b.observe_proposal_chain(&paid.txid, &paid.inputs, &Deep)
            .unwrap();
        let history = b.settled_payment(&paid.txid).unwrap().expect("settled");
        assert_eq!(
            history.outcome,
            crate::store::proposals::SettledOutcome::Completed
        );
        assert!(history.approved_here);
        assert_eq!(history.proposer_slot, Some(0));
        let rows = |m: &Member| {
            [
                "peer_sql_charges",
                "fixed_inbox_slots",
                "retained_artifacts",
                "motions",
                "admission_receipts",
            ]
            .map(|table| {
                m.ledger
                    .connection()
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                        r.get::<_, i64>(0)
                    })
                    .unwrap()
            })
        };
        for cleaned in [false, true] {
            if cleaned {
                b.maintain_proposals(NOW).unwrap();
                assert!(
                    b.ledger.motion(&paid.txid).unwrap().is_none(),
                    "cleanup removes the payment's rows"
                );
            }
            // Per-member charges only: the bounded seen-message cache that
            // makes each refusal permanent is local and charged to nobody.
            let charged = |m: &Member| {
                let usage = m.ledger.measured_resource_usage(2).unwrap().accounted;
                (
                    usage.journal.peer_by_seat,
                    usage.sql.peer_by_seat,
                    usage.blob_bytes.peer_by_seat,
                    usage.blob_files.peer_by_seat,
                )
            };
            let charges = charged(&b);
            let before = (
                rows(&b),
                b.ledger.fixed_test_journal().admission.clone(),
                b.ledger.settled_count().unwrap(),
            );
            let resent = rewrapped_originals(&mut a, paid.txid);
            assert!(!resent.is_empty());
            let turn = pump_signing_events(&a, &mut b, &paid.wallet, &resent);
            assert_eq!(
                turn.refused.settled + turn.redelivered,
                resent.len(),
                "cleaned: {cleaned}"
            );
            if cleaned {
                assert_eq!(
                    turn.refused.settled,
                    resent.len(),
                    "after cleanup nothing is recognised as held"
                );
            }
            let replayed = pump_signing_events(&a, &mut b, &paid.wallet, &paid.proposal);
            assert_eq!(replayed.refused.pending_capacity, 0);
            b.fixed_test_finish_public_inbox(&paid.wallet, NOW).unwrap();
            assert_eq!(
                (
                    rows(&b),
                    b.ledger.fixed_test_journal().admission.clone(),
                    b.ledger.settled_count().unwrap()
                ),
                before,
                "cleaned: {cleaned}: a settled payment's messages stored or charged something"
            );
            assert_eq!(
                charged(&b),
                charges,
                "cleaned: {cleaned}: a member was charged for a settled payment"
            );
            // Local actions are refused, and the chain never reopens it.
            let length = b.ledger.fixed_test_journal().next_sequence;
            b.observe_proposal_chain(&paid.txid, &paid.inputs, &Live)
                .unwrap();
            assert_eq!(b.ledger.fixed_test_journal().next_sequence, length);
            assert!(matches!(
                b.ledger.start_signing_delivery(
                    &paid.txid,
                    1,
                    crate::store::signing_delivery::Action::Approval,
                    NOW
                ),
                Err(crate::store::orderings::LedgerError::ProposalClosed)
            ));
            let header = Header {
                txid: paid.txid,
                proposer_slot: 0,
                memo: String::new(),
                replaces: None,
            };
            assert!(matches!(
                b.ledger.prepare_motion(&header, &base.serialize()),
                Err(crate::store::orderings::LedgerError::ProposalClosed)
            ));
            // The journal itself refuses any per-payment record for it.
            let mut journal = b.ledger.fixed_test_journal();
            let observed = crate::store::proposal_journal::Record::Lifecycle(
                crate::store::proposals::LifecycleJournal::Observed {
                    txid: paid.txid.to_byte_array(),
                },
            );
            assert!(journal.clone().absorb(observed).is_none());
            assert!(journal
                .absorb(crate::store::proposal_journal::Record::Lifecycle(
                    crate::store::proposals::LifecycleJournal::NoticeAcknowledged { high_water: 0 }
                ))
                .is_some());
        }
    }

    /// Nothing a settled payment wrote is still charged to anyone (S17). The
    /// only peer SQL a member may still hold is the other member's current
    /// nonce offers, which are signing supply, not payment data.
    fn assert_no_member_is_charged(member: &Member, index: u16) {
        let usage = member.ledger.measured_resource_usage(2).unwrap().accounted;
        let mut offers = [0u64; 20];
        for (seat, held) in offers.iter_mut().enumerate() {
            *held = member.ledger.connection().query_row(
                "SELECT COALESCE(SUM(c.bytes),0) FROM peer_sql_charges c JOIN fixed_inbox_slots s ON s.slot=c.id
                 WHERE s.kind=3 AND s.author=?1", [seat as i64], |r| r.get::<_, i64>(0)).unwrap() as u64;
        }
        for (class, by_seat, expected) in [
            ("journal", usage.journal.peer_by_seat, [0; 20]),
            ("SQL", usage.sql.peer_by_seat, offers),
            ("blob bytes", usage.blob_bytes.peer_by_seat, [0; 20]),
            ("blob files", usage.blob_files.peer_by_seat, [0; 20]),
        ] {
            assert_eq!(
                by_seat, expected,
                "payment {index}: seat {} still charges members {class} for settled payments",
                member.identity.my_slot
            );
        }
    }

    /// S17 (fast): once a payment's spend is six blocks deep, every member's
    /// charge for it returns, each time, so nothing accumulates over a lifetime.
    #[test]
    fn settled_musig2_payments_return_every_charge_each_time() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("settled-charges");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        for index in 0..20u16 {
            complete_and_settle(&mut a, &mut b, &base_wallet, &base, index);
            for member in [&a, &b] {
                assert_no_member_is_charged(member, index);
                let state = member.ledger.fixed_test_journal();
                assert!(
                    state.admission.entries.is_empty(),
                    "payment {index}: admission tickets remain"
                );
                assert!(
                    state.fixed_acts.payments.payments.is_empty(),
                    "payment {index}: payment records remain"
                );
                assert!(
                    state.signing_delivery.episodes.is_empty(),
                    "payment {index}: delivery episodes remain"
                );
            }
        }
    }

    /// S17 (lifetime, real limits): one proposer's 200 two-member MuSig2
    /// payments are all admitted, signed and settled, and per-member storage
    /// stays flat. Before settlement the other device refused this member's
    /// payments after a fixed number, for life. Run in release through the
    /// qualification runner; it also reports the turn cost at 10 and 200 (C5).
    #[test]
    #[ignore = "lifetime run: release build through the qualification runner"]
    fn two_hundred_settled_musig2_payments_keep_per_member_storage_flat() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("settled-lifetime");
        let mut early = None;
        for index in 0..200u16 {
            if index % 30 == 0 {
                b.fixed_publish_window(0, NOW).unwrap();
                let offers = b
                    .ledger
                    .owed_nonce_windows()
                    .unwrap()
                    .into_iter()
                    .map(|r| r.event_json)
                    .collect::<Vec<_>>();
                pump_signing_events(&b, &mut a, &base_wallet, &offers);
                a.fixed_promote_ready_offers(19).unwrap();
            }
            let started = crate::clock::Instant::now();
            complete_and_settle(&mut a, &mut b, &base_wallet, &base, index);
            let elapsed = started.elapsed();
            for member in [&a, &b] {
                assert_no_member_is_charged(member, index);
            }
            let journal = b.ledger.fixed_test_journal().journal_bytes();
            if index == 10 {
                early = Some((elapsed, journal));
            }
            if index == 199 {
                let (at10, journal10) = early.unwrap();
                eprintln!("S17 lifetime: payment turn {at10:?} at 10, {elapsed:?} at 200; journal {journal10} -> {journal} bytes");
            }
        }
    }

    #[test]
    fn fixed_musig2_marker_wait_is_local_and_recovers_without_approval() {
        use super::super::musig2_status::Musig2State;
        let marker = std::sync::Arc::new(crate::table::nonce_marker::MemoryMarker::default());
        crate::table::nonce_marker::install_for_this_thread(marker.clone());
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-marker-wait");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "marker wait", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let review = b.review_motion(&wallet, &txid).unwrap();
        marker.set_unavailable(true);
        assert!(b.commit_approval(&wallet, &Live, &review, NOW).is_err());
        let state = b.musig2_status(&txid).unwrap().unwrap();
        assert!(state.approved && !state.signature_saved);
        assert_eq!(state.state, Musig2State::NeedsUnlock);
        assert_eq!(state.state.code(), "needs_unlock");
        assert_eq!(b.proposal_counts().unwrap().needs_attention, 1);
        let consent = b.ledger.exact_authorization(&txid).unwrap().unwrap();
        let delivery = b.ledger.signing_delivery_episode(&txid).unwrap().unwrap();
        for reason in [
            "local_capacity",
            "local_evidence_unavailable",
            "public_evidence_unavailable",
        ] {
            b.ledger.musig2_set_status(&txid, Some(reason)).unwrap();
            let status = b.musig2_status(&txid).unwrap().unwrap();
            assert_eq!(status.state, Musig2State::ResourceUnavailable);
            assert!(status.approved && !status.signature_saved);
        }
        b.ledger.fixed_marker_wait(&txid, true).unwrap();
        marker.set_unavailable(false);
        b.observe_proposal_chain(&txid, &review.inputs, &Live)
            .unwrap();
        b.progress_signing_pending(&wallet, NOW).unwrap();
        assert_eq!(
            b.musig2_status(&txid).unwrap().unwrap().state,
            Musig2State::Complete
        );
        assert_eq!(
            b.ledger
                .exact_authorization(&txid)
                .unwrap()
                .unwrap()
                .review_commitment,
            consent.review_commitment
        );
        assert_eq!(b.proposal_counts().unwrap().needs_attention, 0);
        let after = b.ledger.signing_delivery_episode(&txid).unwrap().unwrap();
        assert_eq!(
            (after.generation, after.started, after.expires),
            (delivery.generation, delivery.started, delivery.expires)
        );
    }

    // S16: every file a fixed payment in progress leaves in a member's folder is
    // one its own store recognises, including the current signing kinds, and
    // names the store never writes are refused rather than ignored.
    #[test]
    fn a_fixed_payment_in_progress_is_recognized_by_its_store_shape() {
        use crate::store::shape::{StorePart, StoreShape};
        use std::os::unix::fs::PermissionsExt as _;
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-store-shape");
        b.fixed_publish_window(0, NOW).unwrap();
        let events = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &events);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "shape", NOW)
            .unwrap();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        let slot = b.ledger.fixed_ready_objects(19, 20).unwrap()[0];
        b.fixed_admit_manifest(&wallet, slot, NOW).unwrap();
        let folder = |m: &Member| {
            std::path::PathBuf::from(m.ledger.connection().path().unwrap())
                .parent()
                .unwrap()
                .to_owned()
        };
        for member in [&a, &b] {
            let dir = folder(member);
            let mut shape = StoreShape::new(&dir, "member");
            for entry in std::fs::read_dir(&dir).unwrap() {
                let name = entry.unwrap().file_name().into_string().unwrap();
                if name.starts_with("member") {
                    assert!(
                        matches!(
                            shape.claim(&name),
                            Ok(Some(StorePart::Store | StorePart::Pending))
                        ),
                        "{name} must be recognised"
                    );
                }
            }
        }
        // Reserved slots exist between reservation and install, preallocated to
        // their full limit. Every current kind is recognised at that size.
        use crate::store::signing_blobs::Kind;
        let dir = folder(&a);
        let slots = dir.join("member-signing").join("slots");
        let mut reserved = Vec::new();
        for kind in [
            Kind::AdmissionEvidence,
            Kind::FixedManifest,
            Kind::FixedEvidence,
            Kind::FixedApproval,
            Kind::FixedPublication,
            Kind::FixedCompletion,
            Kind::FixedCompletionPublication,
            Kind::FixedProposerPlan,
            Kind::FixedProposedManifest,
            Kind::FixedProposerOriginals,
        ] {
            let path = slots.join(format!("{}.{}", "c".repeat(64), kind as u8));
            std::fs::File::create(&path)
                .unwrap()
                .set_len(kind.limit() as u64)
                .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            reserved.push(path);
        }
        let mut shape = StoreShape::new(&dir, "member");
        assert!(
            matches!(shape.claim("member-signing"), Ok(Some(StorePart::Store))),
            "current reserved slots are the store's own"
        );
        for path in reserved {
            std::fs::remove_file(path).unwrap();
        }
        let odd = dir.join("member.latchlog.checkpoint.g01");
        std::fs::write(&odd, b"").unwrap();
        std::fs::set_permissions(&odd, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(shape.claim("member.latchlog.checkpoint.g01").is_err());
        std::fs::remove_file(&odd).unwrap();
        let unknown = dir
            .join("member-signing")
            .join("slots")
            .join(format!("{}.34", "a".repeat(64)));
        std::fs::write(&unknown, b"").unwrap();
        std::fs::set_permissions(&unknown, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            shape.claim("member-signing").is_err(),
            "a kind the store never writes"
        );
        std::fs::remove_file(&unknown).unwrap();
        assert!(matches!(
            shape.claim("member-signing"),
            Ok(Some(StorePart::Store))
        ));
        assert_eq!(
            shape.claim("formation.db"),
            Ok(None),
            "another store's name is not claimed"
        );
    }

    // FR7: a failure that belongs to one payment becomes attention on that
    // payment. Signing progress continues for every other payment.
    #[test]
    fn one_failing_payment_does_not_stop_signing_progress_for_the_others() {
        let (mut a, mut b, base_wallet, base) = bootstrap_pair("fixed-payment-fault");
        for _ in 0..2 {
            b.fixed_publish_window(0, NOW).unwrap();
        }
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &base_wallet, &offers);
        for _ in 0..2 {
            a.fixed_promote_ready_offers(19).unwrap();
        }
        let mut payments = Vec::new();
        for index in 0..2u8 {
            let mut coin = base_wallet.0.clone();
            coin.outpoint.txid = Txid::from_byte_array([index + 200; 32]);
            let wallet = Wallet(coin.clone());
            let mut psbt = base.clone();
            psbt.unsigned_tx.input[0].previous_output = coin.outpoint;
            let review = a
                .review_payment_at(&wallet, &psbt.serialize(), "fault isolation", NOW)
                .unwrap();
            let txid = review.txid();
            a.fixed_commit_proposer(&wallet, &Live, &review, None, NOW)
                .unwrap();
            let outgoing = a
                .ledger
                .owed()
                .unwrap()
                .into_iter()
                .filter(|r| r.txid == Some(txid))
                .map(|r| r.event_json)
                .collect::<Vec<_>>();
            pump_signing_events(&a, &mut b, &wallet, &outgoing);
            b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
            let review = b.review_motion(&wallet, &txid).unwrap();
            if index == 1 {
                // Only the second payment is finished by the other member.
                b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
                let final_event = b
                    .ledger
                    .owed()
                    .unwrap()
                    .into_iter()
                    .filter(|r| r.txid == Some(txid))
                    .map(|r| r.event_json)
                    .collect::<Vec<_>>();
                pump_signing_events(&b, &mut a, &wallet, &final_event);
            }
            a.observe_proposal_chain(&txid, &review.inputs, &Live)
                .unwrap();
            payments.push((wallet, txid));
        }
        let (failing, healthy) = (payments[0].1, payments[1].1);
        // This device cannot resolve the first payment's coin in the view it
        // was given: a failure that belongs to that payment alone.
        for _ in 0..4 {
            a.progress_signing_pending(&payments[1].0, NOW).unwrap();
        }
        assert!(
            a.ledger
                .fixed_payment(&healthy)
                .unwrap()
                .unwrap()
                .private_work_retired,
            "the other payment's completion is still handled"
        );
        assert_eq!(
            a.musig2_status(&failing).unwrap().unwrap().state.code(),
            "local_fault"
        );
        assert_eq!(
            a.musig2_status(&healthy).unwrap().unwrap().state.code(),
            "complete"
        );
        // Once the payment can be processed again, its attention clears by itself.
        for _ in 0..4 {
            a.progress_signing_pending(&payments[0].0, NOW).unwrap();
        }
        assert_eq!(
            a.musig2_status(&failing).unwrap().unwrap().state.code(),
            "waiting_for_signatures"
        );
    }

    #[test]
    fn retired_round_messages_cannot_create_payment_or_signing_state() {
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("retired-wire");
        let txid = psbt.unsigned_tx.compute_txid();
        // A modified peer can still sign an old wire frame. Construct the old
        // public framing directly rather than retaining an encoder fallback.
        let mut body = vec![10u8];
        body.extend(a.identity.wallet_id);
        body.extend(txid.to_byte_array());
        body.extend(7u32.to_be_bytes());
        body.push(0);
        body.extend(1u16.to_be_bytes());
        body.extend([2u8; 66]);
        body.push(0);
        let mut frame = vec![2u8];
        frame.extend((body.len() as u32).to_be_bytes());
        frame.extend(body);
        frame.resize(crate::envelope::payload::CLASSES[0], 0);
        let seal = crate::envelope::build::build_frame_seal(
            &a.stream,
            &a.seal,
            &frame,
            &a.identity.wallet_id,
            NOW,
            &mut a.runtime,
        )
        .unwrap();
        let content =
            crate::envelope::build::encrypt(a.stream.conversation(), &seal, &mut a.runtime)
                .unwrap();
        let packet =
            crate::socket::event::mint(&a.publisher, crate::ROUNDTABLE_KIND, "[]", &content, NOW)
                .unwrap();
        let before = b.ledger.nonce_windows().unwrap();
        let turn = pump_signing_events(&a, &mut b, &wallet, &[packet.event]);
        assert_eq!(turn.unopened.malformed, 1);
        assert!(b.ledger.motion(&txid).unwrap().is_none());

        assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
        assert_eq!(b.ledger.nonce_windows().unwrap(), before);
    }

    #[test]
    fn musig2_complete_first_needs_no_local_approval_or_old_round() {
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("complete-first-musig");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "final first", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let review = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        let policy = a.musig2_policy().unwrap().clone();
        let mut observer = member("complete-first-observer", 0, 0x61, &policy);
        observer.context = a.context.clone();
        observer
            .ledger
            .select_proposal_policy(CONFIGURATION)
            .unwrap();
        let before = observer.ledger.nonce_windows().unwrap();
        let mut payload = b.ledger.fixed_completion_payload(&txid).unwrap();
        // This header field was not authenticated by the origin stamp. It
        // cannot supply the verifier's local signer position or block delivery.
        if let Payload::PsbtWithTerms { proposer_slot, .. } = &mut payload {
            *proposer_slot = 19;
        }
        let event = b.mint(&payload, NOW).unwrap();
        let turn = pump_signing_events(&b, &mut observer, &wallet, &[event.event]);
        assert_eq!(turn.refused, Default::default());

        assert!(observer
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
        assert!(observer
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        assert_eq!(observer.ledger.nonce_windows().unwrap(), before);
        observer
            .observe_proposal_chain(&txid, &review.inputs, &Live)
            .unwrap();
        observer.fixed_repair_completed(&wallet, NOW).unwrap();
        assert!(observer
            .begin_broadcast_dispatch(&wallet, &Live, &txid, NOW)
            .unwrap()
            .is_some());
        assert!(observer
            .ledger
            .exact_authorization(&txid)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_member_that_retired_more_windows_than_the_limit_still_opens_one_and_signs() {
        use crate::motion::nonce_window::{Scheme, Scope};
        use crate::table::{nonce_marker, nonce_windows};
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("many-retired-fixed");
        let scope = Scope {
            wallet: b.identity.wallet_id,
            configuration: CONFIGURATION,
            owner: b.seal.public().serialize(),
            proposer: 0,
            scheme: Scheme::Musig2,
        };
        let marker = nonce_marker::installed().unwrap();
        for _ in 0..crate::store::nonce_windows::MAX_LIVE_WINDOWS + 4 {
            let descriptor =
                nonce_windows::open(&mut b.ledger, marker.as_ref(), scope.clone(), [88; 32], 32)
                    .unwrap();
            nonce_windows::retire(&mut b.ledger, marker.as_ref(), descriptor.id(), &scope).unwrap();
        }
        assert!(b.ledger.nonce_windows().unwrap().windows.is_empty());
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "after retirement", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let review = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        assert!(b
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        assert_eq!(b.ledger.nonce_windows().unwrap().windows.len(), 1);
    }

    #[test]
    fn a_retired_fixed_window_recovers_without_reusing_it_or_asking_again() {
        use crate::table::{nonce_marker, nonce_windows};
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("retired-fixed-recovery");
        let old = b.fixed_publish_window(0, NOW).unwrap();
        a.fixed_publish_window(1, NOW).unwrap();
        let offered = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offered);
        a.fixed_promote_ready_offers(19).unwrap();
        let offered = a
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&a, &mut b, &wallet, &offered);
        b.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "retired run", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let scope = b.ledger.nonce_windows().unwrap().windows[&old]
            .descriptor
            .scope
            .clone();
        nonce_windows::retire(
            &mut b.ledger,
            nonce_marker::installed().unwrap().as_ref(),
            old,
            &scope,
        )
        .unwrap();
        let review = b.review_motion(&wallet, &txid).unwrap();
        assert_eq!(
            b.commit_approval(&wallet, &Live, &review, NOW),
            Err(SpendError::Signing)
        );
        let approval = b.ledger.exact_authorization(&txid).unwrap().unwrap();
        for _ in 0..2 {
            b.progress_signing_pending(&wallet, NOW).unwrap();
        }
        assert!(
            b.ledger
                .fixed_proposer_for_payment(&txid, 1)
                .unwrap()
                .is_some(),
            "local unusability must be recoverable without a round-restart command"
        );
        pump_signing_outbox(&b, &mut a, &wallet);
        a.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        for _ in 0..2 {
            a.progress_signing_pending(&wallet, NOW).unwrap();
        }
        pump_signing_outbox(&a, &mut b, &wallet);
        b.progress_signing_pending(&wallet, NOW).unwrap();
        assert!(b
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        assert!(!b.ledger.nonce_windows().unwrap().windows.contains_key(&old));
        assert_eq!(
            b.ledger
                .exact_authorization(&txid)
                .unwrap()
                .unwrap()
                .review_commitment,
            approval.review_commitment
        );
    }


    #[test]
    fn duplicate_inputs_and_nondefault_sighash_are_rejected_before_review() {
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let (wallet, mut psbt) = coin(&policy);
        psbt.inputs[0].sighash_type = Some(bitcoin::sighash::TapSighashType::All.into());
        assert!(musig_hold::hold(
            &policy,
            &wallet,
            &psbt.serialize(),
            &psbt.unsigned_tx.compute_txid()
        )
        .is_err());
        psbt.inputs[0].sighash_type = None;
        psbt.unsigned_tx
            .input
            .push(psbt.unsigned_tx.input[0].clone());
        psbt.inputs.push(psbt.inputs[0].clone());
        assert!(musig_hold::hold(
            &policy,
            &wallet,
            &psbt.serialize(),
            &psbt.unsigned_tx.compute_txid()
        )
        .is_err());
        let e = &wallet.0;
        let evidence = (0..2)
            .map(|i| {
                roundtable_core::spend_verification::script::InputEvidence::new(
                    i,
                    e.outpoint,
                    e.txout.clone(),
                    e.keychain,
                    e.derivation_index,
                )
            })
            .collect::<Vec<_>>();
        assert!(policy.review_payment(&psbt, &evidence).is_err());
    }

    #[test]
    fn final_witness_shape_and_weight_are_checked_independently() {
        let keys = [account(0x61), account(0x62)];
        let policy = RangedMusig2::new(
            Network::Regtest,
            keys.iter().map(AccountKey::cosigner).collect(),
        )
        .unwrap();
        let (wallet, psbt) = coin(&policy);
        let txid = psbt.unsigned_tx.compute_txid();
        let mut held = musig_hold::hold(&policy, &wallet, &psbt.serialize(), &txid).unwrap();
        let ctx = policy.signing_context(Keychain::External, 0).unwrap();
        let msg = held.sighash_for(0).unwrap();
        let nonces = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                generate_secnonce(
                    [i as u8 + 1; 32],
                    k.software_key().unwrap().private_key,
                    ctx.aggregated_pubkey(),
                    msg,
                    b"witness-test",
                )
            })
            .collect::<Vec<_>>();
        let pubs = nonces
            .iter()
            .map(|n| parse_pubnonce(&public_nonce(n)).unwrap())
            .collect::<Vec<_>>();
        let agg = aggregate_nonces(&pubs).unwrap();
        let partials = nonces
            .into_iter()
            .zip(&keys)
            .map(|(n, k)| {
                create_partial(&ctx, k.software_key().unwrap().private_key, n, &agg, msg).unwrap()
            })
            .collect::<Vec<_>>();
        held.psbt.inputs[0].tap_key_sig = Some(TapSignature {
            signature: finalize_signature(&ctx, &agg, &partials, msg).unwrap(),
            sighash_type: bitcoin::TapSighashType::Default,
        });
        let good = Member::extract_musig2_tx(&held.psbt).unwrap();
        held.verify_final_transaction(&good).unwrap();
        assert_eq!(
            good.weight().to_wu(),
            held.payment.maximum_finalized_weight_wu()
        );
        for flag in [0, 1, 2, 3, 0x81] {
            let mut bad = good.clone();
            let mut sig = bad.input[0].witness.iter().next().unwrap().to_vec();
            sig.push(flag);
            bad.input[0].witness = Witness::from_slice(&[sig]);
            assert!(held.verify_final_transaction(&bad).is_err());
        }
        let mut annex = good.clone();
        annex.input[0].witness.push([0x50]);
        assert!(held.verify_final_transaction(&annex).is_err());
        let mut script = good;
        script.input[0].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        assert!(held.verify_final_transaction(&script).is_err());
    }

    #[test]
    fn two_software_seats_review_a_payment_with_bdk_style_change() {
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member("chg-a", 0, 0x61, &policy);
        let mut b = member("chg-b", 1, 0x62, &policy);
        let (wallet, psbt) = payment_with_change(&policy);
        bind_pair(&mut a, &mut b);
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        assert_eq!(review.payment().outputs().len(), 2);
        assert!(!review.payment().outputs()[0].ownership().is_owned());
        assert!(review.payment().outputs()[1].ownership().is_owned());
        a.index_verified_proposal(
            &wallet,
            &review.txid(),
            Some((b"{\"ok\":1}".to_vec(), 25_000, "bcrt1qtest".into())),
        )
        .unwrap();
        let row = a.proposal_summary(&review.txid()).unwrap().unwrap();
        assert!(row.details_available);
        assert_eq!(row.amount_sat, Some(25_000));
        let stored = a.ledger.motion(&review.txid()).unwrap().unwrap();
        let origin = a
            .ledger
            .proposal_lifecycle(&review.txid())
            .unwrap()
            .unwrap()
            .origin
            .unwrap();
        b.ledger
            .prepare_motion_with_origin(&stored.header, &stored.psbt, &origin)
            .unwrap();
        let peer = b.review_motion(&wallet, &review.txid()).unwrap();
        assert_eq!(peer.txid(), review.txid());
        assert!(peer.payment().outputs()[1].ownership().is_owned());
        b.index_verified_proposal(
            &wallet,
            &review.txid(),
            Some((b"{\"ok\":1}".to_vec(), 25_000, "bcrt1qtest".into())),
        )
        .unwrap();
        assert!(
            b.proposal_summary(&review.txid())
                .unwrap()
                .unwrap()
                .details_available
        );
    }

    #[test]
    fn a_musig2_copy_with_other_metadata_reviews_the_same() {
        // FR10 on MuSig2: the review hashed the whole PSBT, so any copy with
        // different metadata was a different review, and a false ownership
        // claim on an outside recipient made it a mismatch.
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member("fr10-a", 0, 0x61, &policy);
        let mut b = member("fr10-b", 1, 0x62, &policy);
        let (wallet, psbt) = payment_with_change(&policy);
        bind_pair(&mut a, &mut b);
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let txid = review.txid();
        let stored = a.ledger.motion(&txid).unwrap().unwrap();
        let origin = a
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .origin
            .unwrap();
        let mut copy = psbt.clone();
        copy.unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0xf0,
                key: vec![1],
            },
            vec![0; 64],
        );
        copy.outputs[0].tap_internal_key = copy.outputs[1].tap_internal_key;
        copy.outputs[1] = Default::default();
        assert_eq!(
            musig_hold::hold(&policy, &wallet, &copy.serialize(), &txid)
                .unwrap()
                .psbt_bytes(),
            musig_hold::hold(&policy, &wallet, &stored.psbt, &txid)
                .unwrap()
                .psbt_bytes()
        );
        b.ledger
            .prepare_motion_with_origin(&stored.header, &copy.serialize(), &origin)
            .unwrap();
        let peer = b.review_motion(&wallet, &txid).unwrap();
        assert_eq!(peer.payment(), review.payment());
        assert_eq!(peer.baseline_commitment, review.baseline_commitment);
        assert!(!peer.payment().outputs()[0].ownership().is_owned());
        assert!(peer.payment().outputs()[1].ownership().is_owned());
    }

    #[test]
    fn a_musig2_approval_does_not_depend_on_which_copy_proved_the_change() {
        // Change past the range a device scans for its own outputs is proven
        // only by the copy's hint. A device that saw a stripped copy reviews
        // it as an outside recipient until the hint arrives; what an approval
        // is bound to must be the same either way, or the hint arriving would
        // void approvals already given.
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member("fr10-far-a", 0, 0x61, &policy);
        // Its own policy: one in memory would share a's cache of known scripts.
        let separate = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut b = member("fr10-far-b", 1, 0x62, &separate);
        let (wallet, mut psbt) = payment_with_change(&policy);
        psbt.unsigned_tx.output[1].script_pubkey =
            policy.script_pubkey(Keychain::Internal, 300).unwrap();
        let key = policy.internal_key(Keychain::Internal, 300).unwrap();
        psbt.outputs[1].tap_internal_key = Some(key);
        psbt.outputs[1].tap_key_origins.insert(
            key,
            (
                vec![],
                (
                    Default::default(),
                    bitcoin::bip32::DerivationPath::from(vec![
                        bitcoin::bip32::ChildNumber::from_normal_idx(1).unwrap(),
                        bitcoin::bip32::ChildNumber::from_normal_idx(300).unwrap(),
                    ]),
                ),
            ),
        );
        bind_pair(&mut a, &mut b);
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "far change", NOW)
            .unwrap();
        assert!(review.payment().outputs()[1].ownership().is_owned());
        let txid = review.txid();
        let stored = a.ledger.motion(&txid).unwrap().unwrap();
        let origin = a
            .ledger
            .proposal_lifecycle(&txid)
            .unwrap()
            .unwrap()
            .origin
            .unwrap();
        let mut stripped = psbt.clone();
        stripped.outputs[1] = Default::default();
        b.ledger
            .prepare_motion_with_origin(&stored.header, &stripped.serialize(), &origin)
            .unwrap();
        let peer = b.review_motion(&wallet, &txid).unwrap();
        assert!(!peer.payment().outputs()[1].ownership().is_owned());
        assert_eq!(peer.baseline_commitment, review.baseline_commitment);
    }

    #[test]
    fn prepared_musig2_payment_indexes_display_facts() {
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member("idx-a", 0, 0x61, &policy);
        let (wallet, psbt) = coin(&policy);
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        let row = a.proposal_summary(&review.txid()).unwrap().unwrap();
        assert!(!row.details_available);
        a.index_verified_proposal(
            &wallet,
            &review.txid(),
            Some((b"{\"ok\":1}".to_vec(), 98_000, "bcrt1qtest".into())),
        )
        .unwrap();
        let row = a.proposal_summary(&review.txid()).unwrap().unwrap();
        assert!(row.details_available);
        assert_eq!(row.amount_sat, Some(98_000));
        assert_eq!(row.recipient.as_deref(), Some("bcrt1qtest"));
        assert_eq!(
            a.proposal_contributions(&wallet, &review.txid())
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn a_private_musig2_draft_is_discarded_not_declined() {
        let policy = RangedMusig2::new(
            Network::Regtest,
            vec![account(0x61).cosigner(), account(0x62).cosigner()],
        )
        .unwrap();
        let mut a = member("dec-priv", 0, 0x61, &policy);
        let (wallet, psbt) = coin(&policy);
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "invoice", NOW)
            .unwrap();
        assert!(a.ledger.is_private_preparation(&review.txid()).unwrap());
        assert!(!a.proposal_decline_eligible(&review.txid()).unwrap());
        assert!(matches!(
            a.decline_motion(&wallet, &review, [0x41; 32], NOW),
            Err(SpendError::Store(LedgerError::ProposalIneligible))
        ));
    }
    #[test]
    fn fixed_nonce_supply_requires_an_available_host_marker() {
        let (_, mut b, _, _) = bootstrap_pair("fixed-no-marker");
        let before = b.ledger.nonce_windows().unwrap();
        crate::table::nonce_marker::clear_for_this_thread();
        assert!(b.fixed_publish_window(0, NOW).is_err());
        assert_eq!(b.ledger.nonce_windows().unwrap(), before);
        assert!(b.ledger.owed_nonce_windows().unwrap().is_empty());
        crate::table::nonce_marker::ensure_for_this_thread();
        b.fixed_publish_window(0, NOW).unwrap();
    }

    #[test]
    fn fixed_replacement_checks_selected_inputs_even_for_an_existing_draft() {
        let (mut member, _peer, first, original) = bootstrap_pair("selected-parent-inputs");
        let mut second_coin = first.0.clone();
        second_coin.outpoint.txid = Txid::from_byte_array([0x82; 32]);
        let other_outpoint = second_coin.outpoint;
        let wallet = Coins(vec![first.0, second_coin]);
        let parent = member
            .review_payment_at(&wallet, &original.serialize(), "", NOW)
            .unwrap();

        let mut disjoint = original.clone();
        disjoint.unsigned_tx.input[0].previous_output = other_outpoint;
        let mut superset = original.clone();
        superset
            .unsigned_tx
            .input
            .push(disjoint.unsigned_tx.input[0].clone());
        superset.inputs.push(disjoint.inputs[0].clone());
        superset.unsigned_tx.output[0].value = Amount::from_sat(197_000);
        for candidate in [disjoint, superset] {
            // Both payments are independently reviewable, with all inputs resolved.
            let bytes = candidate.serialize();
            let existing = member.review_payment_at(&wallet, &bytes, "", NOW).unwrap();
            assert!(matches!(
                member.review_musig2_replacement(&wallet, &Live, &parent.txid(), &bytes, "", NOW),
                Err(SpendError::InvalidPayment)
            ));
            assert!(matches!(
                member.review_musig2_replacement(
                    &wallet,
                    &Live,
                    &existing.txid(),
                    &original.serialize(),
                    "",
                    NOW
                ),
                Err(SpendError::InvalidPayment)
            ));
            assert!(member
                .ledger
                .exact_authorization(&existing.txid())
                .unwrap()
                .is_none());
        }

        let mut edited = original;
        edited.unsigned_tx.output[0].value = Amount::from_sat(97_000);
        let bytes = edited.serialize();
        let child = member
            .review_musig2_replacement(&wallet, &Live, &parent.txid(), &bytes, "", NOW)
            .unwrap();
        let retry = member
            .review_musig2_replacement(&wallet, &Live, &parent.txid(), &bytes, "", NOW)
            .unwrap();
        assert_eq!(child.txid(), retry.txid());
        assert_ne!(child.txid(), parent.txid());
        assert_eq!(retry.inputs(), parent.inputs());
        assert!(member
            .ledger
            .exact_authorization(&child.txid())
            .unwrap()
            .is_none());
        assert!(member
            .ledger
            .exact_authorization(&parent.txid())
            .unwrap()
            .is_none());
    }

    #[test]
    fn fixed_replacement_review_preserves_inputs_without_copying_approval() {
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-replacement");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let parent = a
            .review_payment_at(&wallet, &psbt.serialize(), "original", NOW)
            .unwrap();
        let txid = parent.txid();
        assert!(matches!(
            a.review_musig2_replacement(&wallet, &Live, &txid, &psbt.serialize(), "", NOW),
            Err(SpendError::ReviewChanged)
        ));
        a.commit_approval(&wallet, &Live, &parent, NOW).unwrap();
        let old_session = a
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap();
        let mut edited = psbt.clone();
        edited.unsigned_tx.output[0].value = Amount::from_sat(97_000);
        let replacement = a
            .review_musig2_replacement(&wallet, &Live, &txid, &edited.serialize(), "edited", NOW)
            .unwrap();
        assert_ne!(replacement.txid(), txid);
        assert_ne!(replacement.payment_commitment, parent.payment_commitment);
        assert_eq!(replacement.inputs, parent.inputs);
        assert!(a
            .ledger
            .exact_authorization(&replacement.txid())
            .unwrap()
            .is_none());
        assert_eq!(
            a.fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            old_session
        );
        let mut wrong_inputs = edited.clone();
        wrong_inputs.unsigned_tx.input[0].previous_output.vout += 1;
        assert!(a
            .review_musig2_replacement(&wallet, &Live, &txid, &wrong_inputs.serialize(), "", NOW)
            .is_err());
        // Merely reviewing an edit neither recalls an existing signature nor
        // creates consent for the edited payment. The original can still finish.
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let peer = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &peer, NOW).unwrap();
        pump_signing_outbox(&b, &mut a, &wallet);
        a.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        assert!(a
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        assert!(matches!(
            a.review_musig2_replacement(&wallet, &Live, &txid, &edited.serialize(), "", NOW),
            Err(SpendError::SigningUnnecessary)
        ));
        assert!(a
            .ledger
            .exact_authorization(&replacement.txid())
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_peer_can_decline_a_fixed_payment_before_approving() {
        peer_decline_before_approval(false);
    }

    #[test]
    fn declining_after_failed_fixed_allocation_returns_only_unused_signing_capacity() {
        peer_decline_before_approval(true);
    }

    fn peer_decline_before_approval(failed_allocation: bool) {
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-peer-decline");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "decline", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        let published = a
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap();
        assert!(
            !a.proposal_decline_eligible(&txid).unwrap(),
            "the proposer already signed"
        );
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let peer = b.review_motion(&wallet, &txid).unwrap();
        assert!(!b.ledger.is_private_preparation(&txid).unwrap());
        assert!(b.proposal_decline_eligible(&txid).unwrap());
        let before = b.ledger.nonce_windows().unwrap();
        let capacity_owner = if failed_allocation {
            b.ledger.signing_limits.quota = 1024 * 1024;
            assert!(b.commit_approval(&wallet, &Live, &peer, NOW).is_err());
            assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
            assert_eq!(b.ledger.nonce_windows().unwrap(), before);
            Some(b.ledger.fixed_payment(&txid).unwrap().unwrap().owner)
        } else {
            None
        };
        let declined = b.decline_motion(&wallet, &peer, [0x42; 32], NOW).unwrap();
        assert!(declined.local_declined && declined.closed_by_declines);
        let delivery = b.payment_delivery(&txid, NOW).unwrap().unwrap();
        assert_eq!(
            delivery.kind,
            crate::table::member::PaymentDeliveryKind::Decline
        );
        assert_eq!(
            delivery.phase,
            crate::table::member::PaymentDeliveryPhase::Sharing
        );
        assert_eq!(delivery.minimum_acknowledged_relays, 0);
        assert!(!b.proposal_decline_eligible(&txid).unwrap());
        assert_eq!(b.ledger.nonce_windows().unwrap(), before);
        assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
        if let Some(owner) = capacity_owner {
            assert!(b.ledger.fixed_payment(&txid).unwrap().is_none());
            assert!(b.ledger.fixed_capacity(&txid).unwrap().is_none());
            assert_eq!(
                b.ledger.fixed_test_journal().admission.local_actions[&owner].active_bytes,
                0
            );
            assert!(
                b.ledger.decline_delivery_pending_at(&txid).unwrap(),
                "the decline's own delivery must remain owed"
            );
        }
        pump_signing_outbox(&b, &mut a, &wallet);
        a.observe_proposal_chain(&txid, &review.inputs, &Live)
            .unwrap();
        a.progress_signing_pending(&wallet, NOW).unwrap();
        let state = a.proposal_lifecycle(&txid).unwrap().unwrap();
        assert!(state.closed_by_declines && !state.permits_signing());
        assert!(
            a.ledger.fixed_test_journal().fixed_acts.reserved
                <= 2 * crate::store::fixed_capacity::FRAME,
            "threshold closure must return future signing reservations"
        );
        assert_eq!(
            a.fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            published,
            "a decline cannot recall the signature already published"
        );
    }

    #[test]
    fn a_retained_fixed_manifest_still_finishes_after_a_late_approval_and_reopen() {
        let (mut a, mut b, wallet, psbt) = bootstrap_pair("fixed-late-approval");
        b.fixed_publish_window(0, NOW).unwrap();
        let offers = b
            .ledger
            .owed_nonce_windows()
            .unwrap()
            .into_iter()
            .map(|r| r.event_json)
            .collect::<Vec<_>>();
        pump_signing_events(&b, &mut a, &wallet, &offers);
        a.fixed_promote_ready_offers(19).unwrap();
        let review = a
            .review_payment_at(&wallet, &psbt.serialize(), "late approval", NOW)
            .unwrap();
        let txid = review.txid();
        a.commit_approval(&wallet, &Live, &review, NOW).unwrap();
        pump_signing_outbox(&a, &mut b, &wallet);
        b.fixed_test_finish_public_inbox(&wallet, NOW).unwrap();
        let manifest = b
            .fixed_held_session(&wallet, &txid)
            .unwrap()
            .unwrap()
            .manifest()
            .encode()
            .unwrap();
        assert!(b.ledger.exact_authorization(&txid).unwrap().is_none());
        let database = std::path::PathBuf::from(b.ledger.connection().path().unwrap());
        let layout = StoreLayout::beside(database.parent().unwrap(), "member");
        b.ledger.checkpoint_journal_for_test().unwrap();
        let spare = StoreLayout::beside(database.parent().unwrap(), "spare");
        let temporary =
            crate::store::orderings::Ledger::open(&spare, &mut super::super::OsEntropy).unwrap();
        drop(std::mem::replace(&mut b.ledger, temporary));
        b.ledger =
            crate::store::orderings::Ledger::open(&layout, &mut super::super::OsEntropy).unwrap();
        let later = NOW + 90 * 24 * 60 * 60;
        b.fixed_test_finish_public_inbox(&wallet, later).unwrap();
        assert_eq!(
            b.fixed_held_session(&wallet, &txid)
                .unwrap()
                .unwrap()
                .manifest()
                .encode()
                .unwrap(),
            manifest
        );
        let review = b.review_motion(&wallet, &txid).unwrap();
        b.commit_approval(&wallet, &Live, &review, later).unwrap();
        assert!(b
            .ledger
            .fixed_payment(&txid)
            .unwrap()
            .unwrap()
            .completion
            .is_some());
        let stored = b.ledger.motion(&txid).unwrap().unwrap();
        assert!(b
            .musig2_hold(&wallet, &stored.psbt, &txid)
            .unwrap()
            .complete());
    }
}
