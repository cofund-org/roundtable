//! Versioned, canonical reduced journal state. No live signer capability is
//! serializable: checkpoints retain facts and references only.
use super::{
    orderings::LedgerError,
    proposal_journal::{JournalIndex, Record},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const SNAPSHOT_VERSION: u8 = 34;

type Id = [u8; 32];
type SetupSeat = (Id, u8);
type WalletHistory = (Id, Id);
type NegotiationRows = Vec<(SetupSeat, Vec<u8>)>;
type PolicyRows = Vec<(Id, WalletHistory)>;
type HandoffRows = Vec<(SetupSeat, Id)>;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    version: u8,
    authorizations: Vec<(Vec<u8>, super::latch::LatchState)>,
    nonce_windows: super::nonce_windows::Index,
    nonce_domains: super::nonce_domain::Index,
    tally_checkpoints: super::tally_checkpoints::Index,
    tally_supply: super::tally_supply::Index,
    tally_policy: Option<Vec<u8>>,
    tally_policies: roundtable_core::store::tally_policies::Index,
    fixed_acts: super::fixed_acts::Index,
    signing_delivery: super::signing_delivery::Index,
    frost_formation: super::frost_formation::Index,
    lifecycle: super::lifecycle_state::LifecycleSnapshot,
    admission: super::orderings::admission::Snapshot,
    operating_policy: Option<[u8; 32]>,
    negotiation: NegotiationRows,
    // Reserved empty arrays keep all non-registry wallet checkpoints stable.
    // A checkpoint containing any retired ownership evidence is refused.
    wallet_policies: [(); 0],
    wallet_policies_v2: [(); 0],
    wallet_policy_resolutions: [(); 0],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    wallet_owners: PolicyRows,
    negotiation_handoffs: HandoffRows,
    settlement: super::settlement::Snapshot,
}

fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}

impl Snapshot {
    fn capture(index: &JournalIndex) -> Result<Self, LedgerError> {
        Ok(Self {
            version: SNAPSHOT_VERSION,
            authorizations: index
                .authorizations
                .values()
                .map(|history| {
                    let frame = Record::Authorization(history.current.clone())
                        .encode()
                        .ok_or_else(invalid)?;
                    Ok((frame, history.highest))
                })
                .collect::<Result<_, LedgerError>>()?,
            nonce_windows: index.nonce_windows.clone(),
            nonce_domains: index.nonce_domains.clone(),
            tally_checkpoints: index.tally_checkpoints.clone(),
            tally_supply: index.tally_supply.clone(),
            tally_policy: index.tally_policy.clone(),
            tally_policies: roundtable_core::store::tally_policies::Index::from_pinned(
                index.tally_policy.as_deref(),
            ).map_err(|_| invalid())?,
            fixed_acts: index.fixed_acts.clone(),
            signing_delivery: index.signing_delivery.clone(),
            frost_formation: index.frost_formation.clone(),
            lifecycle: index.lifecycle.snapshot(),
            admission: index.admission.snapshot().ok_or_else(invalid)?,
            operating_policy: index.operating_policy,
            negotiation: index
                .negotiation
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            wallet_policies: [],
            wallet_policies_v2: [],
            wallet_policy_resolutions: [],
            wallet_owners: index.wallet_policies.iter().map(|(k, v)| (*k, *v)).collect(),
            negotiation_handoffs: index
                .negotiation_handoffs
                .iter()
                .map(|(k, v)| (*k, *v))
                .collect(),
            settlement: index.settlement.snapshot(),
        })
    }
}

pub(crate) fn encode(index: &JournalIndex) -> Result<Vec<u8>, LedgerError> {
    validate(index)?;
    let bytes = serde_json::to_vec(&Snapshot::capture(index)?).map_err(|_| invalid())?;
    if bytes.len() > super::log::MAX_LOG_BYTES {
        return Err(LedgerError::Capacity);
    }
    Ok(bytes)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<JournalIndex, LedgerError> {
    if bytes.len() > super::log::MAX_LOG_BYTES {
        return Err(LedgerError::Capacity);
    }
    let snapshot: Snapshot = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if snapshot.version != SNAPSHOT_VERSION {
        return Err(invalid());
    }
    let mut index = JournalIndex::empty();
    index.nonce_windows = snapshot.nonce_windows;
    {
        index.nonce_domains = snapshot.nonce_domains;
        index.tally_checkpoints = snapshot.tally_checkpoints;
        index.tally_supply = snapshot.tally_supply;
        index.tally_policy = snapshot.tally_policy;
        let pinned = roundtable_core::store::tally_policies::Index::from_pinned(index.tally_policy.as_deref())
            .map_err(|_| invalid())?;
        if snapshot.tally_policies != pinned {
            return Err(invalid());
        }
    }
    index.fixed_acts = snapshot.fixed_acts;
    index.signing_delivery = snapshot.signing_delivery;
    index.frost_formation = snapshot.frost_formation;
    index.lifecycle = super::lifecycle_state::LifecycleState::from_snapshot(snapshot.lifecycle)
        .map_err(|_| invalid())?;
    index.admission = super::orderings::admission::Index::from_snapshot(snapshot.admission)
        .ok_or_else(invalid)?;
    // `settled_in_tail` stays 0: a checkpoint has no tail.
    index.settlement =
        super::settlement::Index::from_snapshot(snapshot.settlement).ok_or_else(invalid)?;
    if snapshot.operating_policy.is_some_and(|id| id == [0; 32]) {
        return Err(invalid());
    }
    index.operating_policy = snapshot.operating_policy;
    for (encoded, highest) in snapshot.authorizations {
        let Some(Record::Authorization(current)) = Record::decode(&encoded) else {
            return Err(invalid());
        };
        if highest < current.state {
            return Err(invalid());
        }
        let txid = current.txid;
        let history = super::proposal_journal::SigningHistory { current, highest };
        if index.authorizations.insert(txid, history).is_some() {
            return Err(invalid());
        }
    }

    index.negotiation = sorted_map(snapshot.negotiation)?;
    index.wallet_policies = sorted_map(snapshot.wallet_owners)?;
    index.negotiation_handoffs = sorted_map(snapshot.negotiation_handoffs)?;
    index.pending_completion_bytes =
        index.authorizations.values().try_fold(0usize, |total, r| {
            total
                .checked_add(JournalIndex::completion_size(&r.current).ok_or_else(invalid)?)
                .ok_or_else(invalid)
        })?;
    validate(&index)?;
    // This also rejects duplicate/out-of-order vectors and ignored JSON fields.
    if encode(&index)?.as_slice() != bytes {
        return Err(invalid());
    }
    Ok(index)
}

fn sorted_map<K: Ord, V>(entries: Vec<(K, V)>) -> Result<BTreeMap<K, V>, LedgerError> {
    if entries.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(invalid());
    }
    Ok(entries.into_iter().collect())
}

fn validate(index: &JournalIndex) -> Result<(), LedgerError> {
    if let Some(bytes) = &index.tally_policy {
        let policy = crate::motion::tally_policy::Policy::decode(bytes).map_err(|_| invalid())?;
        if policy.encode().map_err(|_| invalid())? != *bytes
            || index.operating_policy != Some(policy.configuration)
        {
            return Err(invalid());
        }
    }
    if !index.nonce_domains.valid()
        || !index.tally_checkpoints.valid()
        || !index.tally_supply.valid()
    {
        return Err(invalid());
    }
    if !index.fixed_acts.valid() || !index.nonce_windows.valid() || !index.signing_delivery.valid()
    {
        return Err(invalid());
    }
    let mut delivery_check = index.clone();
    for id in index.signing_delivery.episodes.keys() {
        delivery_check.refresh_delivery_candidate(*id);
    }
    if delivery_check.signing_delivery.renewable != index.signing_delivery.renewable {
        return Err(invalid());
    }
    for p in index
        .fixed_acts
        .payments
        .payments
        .values()
        .filter(|p| p.proposer_host.is_some())
    {
        use bitcoin::hashes::Hash;
        if index
            .authorization(&bitcoin::Txid::from_byte_array(p.txid))
            .is_none_or(|a| a.recovered || a.baseline_commitment != p.baseline)
        {
            return Err(invalid());
        }
    }
    if index.fixed_acts.closed.iter().any(|txid| {
        index
            .lifecycle
            .proposal(txid)
            .is_none_or(|p| !p.work_closed())
    }) {
        return Err(invalid());
    }
    index.admission.validate().ok_or_else(invalid)?;
    for entry in index
        .admission
        .entries
        .values()
        .filter(|entry| entry.peer_psbt_bytes.is_some())
    {
        if index
            .lifecycle
            .proposal(&entry.prepared.txid)
            .is_none_or(|p| !p.quorum_complete)
        {
            return Err(invalid());
        }
    }

    // S17: a settled payment holds nothing but its history.
    if !index.settlement.valid() {
        return Err(invalid());
    }
    for txid in index.settlement.settled().keys() {
        use bitcoin::hashes::Hash;
        let id = bitcoin::Txid::from_byte_array(*txid);
        if index.lifecycle.proposal(txid).is_some()
            || index.fixed_acts.payments.payments.contains_key(txid)
            || index.fixed_acts.capacity.contains_key(txid)
            || index.fixed_acts.acts.values().any(|a| a.txid == *txid)
            || index
                .fixed_acts
                .proposers
                .entries
                .values()
                .any(|p| p.txid == *txid)
            || index.admission.primary_by_txid.contains_key(txid)
            || index
                .admission
                .entries
                .values()
                .any(|e| e.prepared.txid == *txid)
            || index
                .admission
                .local_actions
                .values()
                .any(|a| a.txid == *txid)
            || index.signing_delivery.episodes.contains_key(txid)
            || index.authorizations.contains_key(&id)
        {
            return Err(invalid());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewed_consent_keeps_the_exact_input_set_and_prior_progress_after_compaction() {
        use super::super::latch::{LatchRecord, LatchState};
        use bitcoin::{hashes::Hash, OutPoint, Txid};

        let mut index = JournalIndex::empty();
        let txid = Txid::from_byte_array([27; 32]);
        let inputs = (0..32)
            .map(|vout| OutPoint { txid, vout })
            .collect::<Vec<_>>();
        let mut exact = LatchRecord {
            txid,
            outpoints: inputs.clone(),
            state: LatchState::Signing,
        }
        .fixture_authorization();
        for phase in [
            LatchState::Signing,
            LatchState::Signed,
            LatchState::Released,
            LatchState::Signing,
        ] {
            exact.state = phase;
            index.absorb(Record::Authorization(exact.clone())).unwrap();
        }
        let bytes = encode(&index).unwrap();
        let reopened = decode(&bytes).unwrap();
        let history = &reopened.authorizations[&txid];
        assert_eq!(history.current, exact);
        assert_eq!(history.highest, LatchState::Released);
        assert!(reopened.pending_completion_bytes > 0);

        exact.outpoints[0].vout = 32;
        assert!(index.absorb(Record::Authorization(exact)).is_none());

        let mut invalid = Snapshot::capture(&reopened).unwrap();
        let mut signed = history.current.clone();
        signed.state = LatchState::Signed;
        invalid.authorizations[0] = (
            Record::Authorization(signed).encode().unwrap(),
            LatchState::Signing,
        );
        assert!(decode(&serde_json::to_vec(&invalid).unwrap()).is_err());
    }

    /// S17: a settled payment leaves only its history, across a checkpoint;
    /// later per-payment records for it are refused, table-wide ones are not.
    #[test]
    fn a_settled_payment_survives_the_checkpoint_as_history_only() {
        use crate::store::latch::LatchState;
        use crate::store::proposals::{ExactAuthorization, LifecycleJournal};
        use crate::store::settlement::{History, Outcome, Record as S};
        use bitcoin::hashes::Hash;
        let mut index = JournalIndex::empty();
        let txid = bitcoin::Txid::from_byte_array([7; 32]);
        index
            .absorb(Record::Authorization(ExactAuthorization {
                txid,
                outpoints: vec![bitcoin::OutPoint::null()],
                baseline_commitment: [1; 32],
                review_commitment: [2; 32],
                terms_id: None,
                incarnation: 1,
                recovered: false,
                state: LatchState::Signing,
            }))
            .unwrap();
        assert!(index.pending_completion_bytes > 0);
        let history = History {
            outcome: Outcome::Completed,
            spender: None,
            proposer: Some(0),
            approvers: 1,
            decliners: 0,
            approved_here: true,
            memo: String::new(),
            amount_sat: None,
            recipient: None,
            first_seen_sequence: 1,
            first_seen_at: None,
            broadcast_at: None,
            settled_at: 1,
        };
        index
            .absorb(Record::Settlement(S::Settled {
                txid: [7; 32],
                history,
            }))
            .unwrap();
        assert_eq!(
            index.pending_completion_bytes, 0,
            "a settled payment reserves nothing"
        );
        assert!(index.authorizations.is_empty());
        assert!(index
            .clone()
            .absorb(Record::Lifecycle(LifecycleJournal::Observed {
                txid: [7; 32]
            }))
            .is_none());
        assert!(index
            .clone()
            .absorb(Record::Lifecycle(LifecycleJournal::NoticeAcknowledged {
                high_water: 0
            }))
            .is_some());
        let bytes = encode(&index).unwrap();
        let restored = decode(&bytes).unwrap();
        assert!(restored.settlement.is_settled(&[7; 32]));
        assert!(restored.settlement.pending_cleanup.contains(&[7; 32]));
        assert_eq!(restored.settled_in_tail, 0);
        assert_eq!(encode(&restored).unwrap(), bytes);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["version"] = 24.into();
        assert!(
            decode(&serde_json::to_vec(&value).unwrap()).is_err(),
            "no compatibility with version 24"
        );
    }
    use crate::store::{
        latch::{LatchRecord, LatchState},
        proposals::{ClosureCause, LifecycleJournal},
    };
    use bitcoin::hashes::Hash;
    #[test]
    fn retired_execution_families_are_absent_and_cannot_be_added_to_a_checkpoint() {
        let index = JournalIndex::empty();
        let value: serde_json::Value = serde_json::from_slice(&encode(&index).unwrap()).unwrap();
        for field in ["musig2", "frost", "nonce_streams", "commands"] {
            assert!(value.get(field).is_none());
            let mut injected = value.clone();
            injected[field] = serde_json::json!({});
            assert!(decode(&serde_json::to_vec(&injected).unwrap()).is_err());
        }
        // Retired top-level tags remain unassigned; formation's 15/32 and
        // 15/33 subfamilies and current fixed records retain separate owners.
        for prefix in [
            vec![11, 2],
            vec![12],
            vec![15, 1, 0],
            vec![15, 1, 1],
            vec![16, 1, 1],
            vec![16, 2],
            vec![20, 1],
            vec![21, 1],
        ] {
            let mut raw = prefix;
            raw.extend([0u8; 256]);
            assert!(Record::decode(&raw).is_none());
        }
    }

    #[test]
    fn registry_checkpoint_binds_one_owner_and_rejects_obsolete_claims() {
        let (policy, wallet, history) = ([51; 32], [52; 32], [53; 32]);
        let claim = Record::WalletPolicy { policy, wallet, history };
        let mut index = JournalIndex::empty();
        let mut raw = claim.encode().unwrap();
        assert_eq!(Record::decode(&raw), Some(claim.clone()));
        for old in [8, 13, 14] {
            raw[0] = old;
            assert!(Record::decode(&raw).is_none());
        }
        index.absorb(claim.clone()).unwrap();
        let mut restored = decode(&encode(&index).unwrap()).unwrap();
        restored.absorb(claim).unwrap();
        assert!(restored.absorb(Record::WalletPolicy { policy, wallet, history: [54; 32] }).is_none());
        assert_eq!(restored.wallet_policies.get(&policy), Some(&(wallet, history)));
        let empty = encode(&JournalIndex::empty()).unwrap();
        for (field, records) in [
            ("wallet_policies", serde_json::json!([[policy, [wallet, history]]])),
            ("wallet_policies_v2", serde_json::json!([[policy, [[wallet, history]]]])),
            ("wallet_policy_resolutions", serde_json::json!([[policy, policy]])),
        ] {
            let mut value: serde_json::Value = serde_json::from_slice(&empty).unwrap();
            value[field] = records;
            assert!(serde_json::from_value::<Snapshot>(value).is_err());
        }
    }

    #[test]
    fn pending_f1_and_explicit_notice_survive_canonical_snapshot() {
        let mut index = JournalIndex::empty();
        let txid = bitcoin::Txid::from_byte_array([7; 32]);
        index
            .absorb(Record::Authorization(
                LatchRecord {
                    txid,
                    outpoints: vec![bitcoin::OutPoint::null()],
                    state: LatchState::Signing,
                }
                .fixture_authorization(),
            ))
            .unwrap();
        index
            .absorb(Record::Lifecycle(LifecycleJournal::ClosureRecorded {
                txid: txid.to_byte_array(),
                cause: ClosureCause::Declines,
                notice: Some(4),
            }))
            .unwrap();
        let bytes = encode(&index).unwrap();
        let restored = decode(&bytes).unwrap();
        assert_eq!(
            restored.pending_completion_bytes,
            index.pending_completion_bytes
        );
        assert!(restored.pending_completion_bytes > 0);
        assert_eq!(restored.authorizations[&txid], index.authorizations[&txid]);
        assert_eq!(restored.lifecycle, index.lifecycle);
        assert_eq!(encode(&restored).unwrap(), bytes);
    }
    #[test]
    fn snapshot_rejects_reformatted_or_version_unknown_bytes() {
        let bytes = encode(&JournalIndex::empty()).unwrap();
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["version"] = 7.into();
        assert!(decode(&serde_json::to_vec(&value).unwrap()).is_err());
        assert!(decode(
            &serde_json::to_vec_pretty(
                &serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
            )
            .unwrap()
        )
        .is_err());
    }
}
