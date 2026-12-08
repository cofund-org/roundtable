//! Immutable public dependency closure and its initial envelopes. This is a
//! delivery obligation, never a source of consent or private nonce authority.
use crate::{
    addressing::TableStream,
    crypto::stream::StreamKey,
    envelope::{build, open, payload::Payload},
    motion::{
        sign_protocol::{self, Approval, Fragment},
        signing_context::Checked,
        tally_codec::{Id, Reader},
    },
    socket::{
        event::{self, Window},
        seams::{Entropy, StreamSigner},
    },
    store::{
        orderings::{fixed_inbox::Table, Ledger, LedgerError, RetainedArtifact},
        signing_blobs::{BlobRef, Kind},
    },
};
use bitcoin::{hashes::Hash, secp256k1::XOnlyPublicKey, Txid};
use std::collections::{BTreeMap, BTreeSet};
const MAX_ITEMS: usize = sign_protocol::MAX_FRAGMENTS + 19;
#[path = "tally_delivery_work.rs"]
mod work;
pub(crate) use work::Preparation;
fn invalid() -> LedgerError {
    LedgerError::ContextMismatch
}
pub(crate) fn scope(act: Id) -> Id {
    sign_protocol::digest(b"tally-dependency-delivery", &act)
}
pub(crate) struct Item {
    pub event: Vec<u8>,
    pub id: Id,
    pub logical: Id,
    pub seal: Vec<u8>,
    pub at: u64,
    pub class: u32,
}
pub(crate) struct Bundle {
    act: Id,
    items: Vec<Item>,
}
/// Immutable encoding facts, not authentication or signing permission. The
/// caller must freshly authenticate the current file against its protected
/// reference before matching it here. Consent, ownership and reserved capacity
/// are checked separately on every use; no observation of storage is retained.
/// One original approval holds at most Kind::TallyDependencies.limit() bytes of
/// canonical encoding. It has no serialization, shared cache or clone.
pub(crate) struct BundleFingerprint {
    act: Id,
    encoded: crate::store::blob_format::ExpectedBlob,
    sql_bytes: u64,
}
impl BundleFingerprint {
    pub(crate) fn encoded(&self) -> &crate::store::blob_format::ExpectedBlob {
        &self.encoded
    }
    pub(crate) fn matching_sql_bytes(
        &self,
        act: Id,
        reference: &BlobRef,
    ) -> Result<u64, LedgerError> {
        if self.act != act || self.encoded.reference() != reference {
            return Err(invalid());
        }
        Ok(self.sql_bytes)
    }
}
impl Bundle {
    pub(crate) fn fingerprint(&self, history: Id) -> Result<BundleFingerprint, LedgerError> {
        let body = self.encode()?;
        let encoded = crate::store::blob_format::ExpectedBlob::new(
            history,
            scope(self.act),
            Kind::TallyDependencies,
            &body,
        )
        .map_err(|_| invalid())?;
        Ok(BundleFingerprint {
            act: self.act,
            encoded,
            sql_bytes: self.sql_bytes()?,
        })
    }
    pub(crate) fn act(&self) -> Id {
        self.act
    }
    pub(crate) fn items(&self) -> &[Item] {
        &self.items
    }
    pub(crate) fn sql_bytes(&self) -> Result<u64, LedgerError> {
        self.items.iter().try_fold(0u64, |n, i| {
            n.checked_add((i.event.len() + i.seal.len() + 8192) as u64)
                .ok_or(LedgerError::Capacity)
        })
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>, LedgerError> {
        if self.act == [0; 32] || self.items.is_empty() || self.items.len() > MAX_ITEMS {
            return Err(invalid());
        }
        let mut out = b"RTTD1".to_vec();
        out.extend(self.act);
        out.push(self.items.len() as u8);
        let mut ids = BTreeSet::new();
        for i in &self.items {
            if i.id == [0; 32]
                || !ids.insert(i.id)
                || i.seal.is_empty()
                || i.event.is_empty()
                || i.seal.len() > event::MAX_EVENT_BYTES
                || i.event.len() > event::MAX_EVENT_BYTES
            {
                return Err(invalid());
            }
            out.extend(i.id);
            out.extend(i.logical);
            out.extend(i.at.to_be_bytes());
            out.extend(i.class.to_be_bytes());
            out.extend((i.seal.len() as u32).to_be_bytes());
            out.extend((i.event.len() as u32).to_be_bytes());
            out.extend(&i.seal);
            out.extend(&i.event);
        }
        if out.len() + crate::store::signing_blobs::HEADER > Kind::TallyDependencies.limit() {
            return Err(LedgerError::Capacity);
        }
        Ok(out)
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, LedgerError> {
        let mut r = Reader::new(bytes, Kind::TallyDependencies.limit()).map_err(|_| invalid())?;
        if r.take(5).map_err(|_| invalid())? != b"RTTD1" {
            return Err(invalid());
        }
        let act = r.fixed().map_err(|_| invalid())?;
        let count = r.u8().map_err(|_| invalid())? as usize;
        if count == 0 || count > MAX_ITEMS {
            return Err(invalid());
        }
        let mut items = Vec::new();
        for _ in 0..count {
            let id = r.fixed().map_err(|_| invalid())?;
            let logical = r.fixed().map_err(|_| invalid())?;
            let at = r.u64().map_err(|_| invalid())?;
            let class = r.u32().map_err(|_| invalid())?;
            let a = r.u32().map_err(|_| invalid())? as usize;
            let b = r.u32().map_err(|_| invalid())? as usize;
            if a > event::MAX_EVENT_BYTES || b > event::MAX_EVENT_BYTES {
                return Err(invalid());
            }
            let seal = r.take(a).map_err(|_| invalid())?.to_vec();
            let event = r.take(b).map_err(|_| invalid())?.to_vec();
            items.push(Item {
                id,
                logical,
                at,
                class,
                seal,
                event,
            });
        }
        r.end().map_err(|_| invalid())?;
        let result = Self { act, items };
        if result.encode()?.as_slice() != bytes {
            return Err(invalid());
        }
        Ok(result)
    }
    #[cfg(test)]
    pub(crate) fn verify(
        &self,
        checked: &Checked,
        author: u8,
        stream: &StreamKey,
        publisher: XOnlyPublicKey,
    ) -> Result<Vec<RetainedArtifact>, LedgerError> {
        let groups = checked
            .manifest()
            .groups
            .iter()
            .filter(|g| g.mask & (1 << author) != 0)
            .map(|g| g.mask)
            .collect::<Vec<_>>();
        if checked
            .plan(author, &groups)
            .map_err(|_| invalid())?
            .id()
            .map_err(|_| invalid())?
            != self.act
        {
            return Err(invalid());
        }
        self.artifacts(stream, checked.profile().wallet, publisher)?;
        let seals = self
            .items
            .iter()
            .map(|i| i.seal.clone())
            .collect::<Vec<_>>();
        verify_seals(checked, author, stream, &seals)
    }
    #[cfg(test)]
    pub(crate) fn artifacts(
        &self,
        stream: &StreamKey,
        wallet: Id,
        publisher: XOnlyPublicKey,
    ) -> Result<Vec<RetainedArtifact>, LedgerError> {
        (0..self.items.len())
            .map(|index| self.artifact(index, stream, wallet, publisher))
            .collect()
    }
    pub(crate) fn artifact(
        &self,
        index: usize,
        stream: &StreamKey,
        wallet: Id,
        publisher: XOnlyPublicKey,
    ) -> Result<RetainedArtifact, LedgerError> {
        let i = self.items.get(index).ok_or_else(invalid)?;
        #[cfg(test)]
        artifact_observer::record();
        let addressing =
            TableStream::participants(publisher, vec![publisher]).map_err(|_| invalid())?;
        let outer = event::admit(
            &i.event,
            &addressing,
            Window {
                table_created: 0,
                backdate_margin: 0,
                now: i.at,
            },
        )
        .map_err(|_| invalid())?;
        crate::socket::observation::note_event(&outer.id, &outer.content);
        let opened = open::open_wrap(stream, &wallet, &outer.content).map_err(|_| invalid())?;
        if outer.id != i.id
            || outer.created_at != i.at
            || opened.seal_json != i.seal
            || opened.logical_id != i.logical
            || opened.payload.encode().map_err(|_| invalid())?.len() as u32 != i.class
        {
            return Err(invalid());
        }
        RetainedArtifact::from_opened(&opened).ok_or_else(invalid)
    }
}
/// Count actual envelope checks, independently of queue outcomes or timing.
#[cfg(test)]
pub(crate) mod artifact_observer {
    use std::cell::Cell;
    thread_local! { static COUNT: Cell<Option<usize>> = const { Cell::new(None) }; }
    pub(crate) struct Capture(std::marker::PhantomData<std::rc::Rc<()>>);
    impl Capture {
        pub(crate) fn start() -> Self {
            COUNT.with(|v| {
                assert!(v.get().is_none());
                v.set(Some(0));
            });
            Self(std::marker::PhantomData)
        }
        pub(crate) fn count(&self) -> usize {
            COUNT.with(|v| v.get().unwrap())
        }
    }
    impl Drop for Capture {
        fn drop(&mut self) {
            COUNT.with(|v| v.set(None));
        }
    }
    pub(super) fn record() {
        COUNT.with(|v| {
            if let Some(n) = v.get() {
                v.set(Some(n + 1));
            }
        });
    }
}
#[cfg(test)]
fn verify_seals(
    checked: &Checked,
    author: u8,
    stream: &StreamKey,
    seals: &[Vec<u8>],
) -> Result<Vec<RetainedArtifact>, LedgerError> {
    let profile = checked.profile();
    let txid = checked.manifest().proposal.txid().map_err(|_| invalid())?;
    let mut fragments = Vec::new();
    let mut approvals = BTreeSet::new();
    let mut logical = BTreeSet::new();
    let mut result = Vec::new();
    for seal in seals {
        let opened = open::open_seal(stream, &profile.wallet, seal).map_err(|_| invalid())?;
        let seat = profile
            .owners
            .iter()
            .position(|key| *key == opened.author.serialize())
            .ok_or_else(invalid)? as u8;
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } = &opened.payload
        else {
            return Err(invalid());
        };
        if *wallet_id != profile.wallet
            || *unsigned_txid != txid
            || !logical.insert(opened.logical_id)
        {
            return Err(invalid());
        }
        if seat == profile.proposer {
            fragments.push(Fragment::decode(body).map_err(|_| invalid())?);
        } else {
            if seat == author || !approvals.insert(seat) {
                return Err(invalid());
            }
            checked
                .verify_approval(Approval::decode(body).map_err(|_| invalid())?, seat)
                .map_err(|_| invalid())?;
        }
        result.push(RetainedArtifact::from_opened(&opened).ok_or_else(invalid)?);
    }
    fragments.sort_by_key(|f| f.index);
    if Fragment::assemble(profile.proposer, &fragments).map_err(|_| invalid())?
        != checked.manifest_bytes()
    {
        return Err(invalid());
    }
    Ok(result)
}
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare(
    ledger: &Ledger,
    checked: &Checked,
    author: u8,
    stream: &StreamKey,
    publisher: &impl StreamSigner,
    now: u64,
    entropy: &mut impl Entropy,
) -> Result<Bundle, LedgerError> {
    let groups = checked
        .manifest()
        .groups
        .iter()
        .filter(|g| g.mask & (1 << author) != 0)
        .map(|g| g.mask)
        .collect::<Vec<_>>();
    let id = checked
        .plan(author, &groups)
        .map_err(|_| invalid())?
        .id()
        .map_err(|_| invalid())?;
    let act = ledger.fixed_act(id)?;
    let txid = Txid::from_byte_array(act.txid);
    let owners = checked
        .profile()
        .owners
        .iter()
        .map(|p| XOnlyPublicKey::from_slice(p).map_err(|_| invalid()))
        .collect::<Result<Vec<_>, _>>()?;
    let table = Table {
        wallet: checked.profile().wallet,
        configuration: checked.profile().configuration,
        scheme: checked.profile().scheme,
        owners: &owners,
        local: Some(author),
    };
    let mut originals =
        crate::table::fixed_proposing::decode_originals(&ledger.fixed_read(&act.evidence)?).ok();
    if originals.is_none() {
        for slot in ledger.fixed_payment_objects(&txid, 2)? {
            let object = match ledger.fixed_read_object(slot) {
                Ok(object) => object,
                Err(LedgerError::ContextMismatch) => continue,
                Err(error) => return Err(error),
            };
            if object.author == checked.profile().proposer
                && object.body == checked.manifest_bytes()
                && object.verify_origins(stream, &table).is_ok()
            {
                originals = Some(object.originals);
                break;
            }
        }
    }
    let mut seals = originals.ok_or_else(invalid)?;
    for slot in ledger.fixed_session_approvals(&txid, checked.id())? {
        let object = match ledger.fixed_read_object(slot) {
            Ok(o) => o,
            Err(LedgerError::ContextMismatch) => continue,
            Err(e) => return Err(e),
        };
        if object.author == author || object.author == checked.profile().proposer {
            continue;
        }
        if object.verify_origins(stream, &table).is_ok()
            && checked
                .verify_approval(
                    Approval::decode(&object.body).map_err(|_| invalid())?,
                    object.author,
                )
                .is_ok()
        {
            seals.extend(object.originals);
        }
    }
    let artifacts = verify_seals(checked, author, stream, &seals)?;
    let sorted = artifacts
        .into_iter()
        .map(|a| (a.logical_id, a))
        .collect::<BTreeMap<_, _>>();
    let mut items = Vec::new();
    for artifact in sorted.into_values() {
        let opened = open::open_seal(stream, &checked.profile().wallet, &artifact.seal_json)
            .map_err(|_| invalid())?;
        let minted = build::wrap_retained_seal(
            stream,
            publisher,
            &checked.profile().wallet,
            &artifact.seal_json,
            now,
            entropy,
        )
        .map_err(|_| invalid())?;
        items.push(Item {
            id: minted.id,
            logical: artifact.logical_id,
            event: minted.event,
            seal: artifact.seal_json,
            at: now,
            class: opened.payload.encode().map_err(|_| invalid())?.len() as u32,
        });
    }
    let result = Bundle { act: id, items };
    result.verify(checked, author, stream, publisher.public())?;
    result.encode()?;
    Ok(result)
}

#[cfg(test)]
mod fingerprint_tests {
    use super::*;

    #[test]
    fn dependency_fingerprint_binds_act_bytes_and_capacity() {
        // Canonical public shape only; a fingerprint never authenticates peers.
        let mut bundle = Bundle {
            act: [1; 32],
            items: vec![
                Item {
                    event: vec![2; 31],
                    id: [3; 32],
                    logical: [4; 32],
                    seal: vec![5; 17],
                    at: 6,
                    class: 7,
                },
                Item {
                    event: vec![8; 19],
                    id: [9; 32],
                    logical: [10; 32],
                    seal: vec![11; 23],
                    at: 12,
                    class: 13,
                },
            ],
        };
        let bytes = bundle.encode().unwrap();
        let history = [15; 32];
        let held = bundle.fingerprint(history).unwrap();
        // Each candidate has a valid digest for its own bytes. Authentication
        // alone cannot substitute a different body, history, scope or kind for
        // this original proof. Missing/corrupt current files are tested through
        // the actual approval continuation in tally_approval_preparation_tests.
        let reference = |history, execution, kind, body: &[u8]| {
            let (reference, encoded) =
                crate::store::blob_format::encode(history, execution, kind, body).unwrap();
            crate::store::blob_format::verify(history, &reference, &encoded).unwrap();
            reference
        };
        let expected = reference(
            history,
            scope(bundle.act()),
            Kind::TallyDependencies,
            &bytes,
        );
        let decoded = Bundle::decode(&bytes).unwrap();
        assert_eq!(
            held.matching_sql_bytes(bundle.act(), &expected).unwrap(),
            decoded.sql_bytes().unwrap()
        );
        assert_eq!(decoded.sql_bytes().unwrap(), 31 + 17 + 19 + 23 + 2 * 8192);
        assert!(held.matching_sql_bytes([14; 32], &expected).is_err());
        let mut altered = bytes.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(Bundle::decode(&altered).is_ok());
        bundle.items.reverse();
        for candidate in [
            reference(
                history,
                scope(bundle.act()),
                Kind::TallyDependencies,
                &altered,
            ),
            reference(
                history,
                scope(bundle.act()),
                Kind::TallyDependencies,
                &bytes[..bytes.len() - 1],
            ),
            reference(
                history,
                scope(bundle.act()),
                Kind::TallyDependencies,
                &bundle.encode().unwrap(),
            ),
            reference(
                [16; 32],
                scope(bundle.act()),
                Kind::TallyDependencies,
                &bytes,
            ),
            reference(history, [17; 32], Kind::TallyDependencies, &bytes),
            reference(history, scope(bundle.act()), Kind::Request, &bytes),
        ] {
            assert!(held.matching_sql_bytes(bundle.act(), &candidate).is_err());
        }
        assert_eq!(
            held.matching_sql_bytes([1; 32], &expected).unwrap(),
            decoded.sql_bytes().unwrap()
        );
    }
}
