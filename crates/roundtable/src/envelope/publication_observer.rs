//! Non-shipping observation of locally minted, authenticated public evidence.
//!
//! Minting is not publication, admission, retention or signing authority. The
//! fixture must intersect IDs with actual outgoing traffic and bind authors to
//! the agreed roster. No keys, secret nonces, permits or reset API are exposed.
use std::{collections::BTreeMap, sync::Mutex};

use bitcoin::{
    hashes::{sha256, Hash},
    Txid,
};
use serde_json::{json, Value};

use super::{open, payload::Payload};
use crate::{
    crypto::stream::StreamKey,
    motion::{
        sign_protocol::{self, Approval, Fragment, Manifest, ManifestOffer},
        tally_checkpoint::Checkpoint,
        tally_nonce::Offer,
    },
    socket::event::{lower_hex, Minted},
};

type Id = [u8; 32];
const MAX_RECORDS: usize = 8192;
const MAX_BYTES: usize = 8 * 1024 * 1024;
const MAX_JSON: usize = 32 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Proof {
    NonceOffer(Box<Offer>),
    Checkpoint(Box<Checkpoint>),
    Fragment(Fragment),
    Approval(Approval),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Record {
    event: Id,
    logical: Id,
    wallet: Id,
    author: Id,
    txid: Txid,
    sealed_at: u64,
    original_seat: Option<u8>,
    proof: Proof,
    bytes: usize,
}

/// A complete observation is unavailable after overflow, poison or inconsistency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unavailable;

impl Record {
    fn opened(event: Id, opened: open::Opened) -> Result<Option<Self>, Unavailable> {
        let Payload::FixedSigning {
            wallet_id,
            unsigned_txid,
            body,
        } = opened.payload
        else {
            return Ok(None);
        };
        let proof = if body.get(..2) == Some(&[3, 7]) {
            let checkpoint = sign_protocol::decode_checkpoint(&body).map_err(|_| Unavailable)?;
            if checkpoint.wallet != wallet_id
                || checkpoint.owner != opened.author.serialize()
                || unsigned_txid != Txid::all_zeros()
                || opened.sealed_at != u64::from(checkpoint.timestamp)
            {
                return Err(Unavailable);
            }
            Proof::Checkpoint(Box::new(checkpoint))
        } else if body.get(..2) == Some(&[2, 3]) {
            let offer = Offer::decode(&body).map_err(|_| Unavailable)?;
            if offer.header.wallet != wallet_id
                || offer.header.owner_seal != opened.author.serialize()
                || unsigned_txid != Txid::all_zeros()
            {
                return Err(Unavailable);
            }
            // Allocation and announcement are separate durable actions. The
            // header anchor need not equal the original availability-seal time.
            Proof::NonceOffer(Box::new(offer))
        } else if body.get(..2) == Some(&[1, 2]) {
            Proof::Fragment(Fragment::decode(&body).map_err(|_| Unavailable)?)
        } else if body.get(..2) == Some(&[1, 1]) {
            if unsigned_txid == Txid::all_zeros() {
                return Err(Unavailable);
            }
            Proof::Approval(Approval::decode(&body).map_err(|_| Unavailable)?)
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
            event,
            logical: opened.logical_id,
            wallet: wallet_id,
            author: opened.author.serialize(),
            txid: unsigned_txid,
            sealed_at: opened.sealed_at,
            original_seat: None,
            proof,
            bytes: body.len() + 256,
        }))
    }

    fn json(&self) -> Result<Value, Unavailable> {
        let proof = match &self.proof {
            Proof::NonceOffer(o) => json!({"kind":"nonce_offer",
                "sha256":lower_hex(&sha256::Hash::hash(&o.encode().map_err(|_| Unavailable)?).to_byte_array()),
                "header":lower_hex(&o.header.encode().map_err(|_| Unavailable)?)}),
            Proof::Approval(a) => json!({"kind":"approval",
                "sha256":lower_hex(&sha256::Hash::hash(&a.encode().map_err(|_| Unavailable)?).to_byte_array()),
                "author":a.author,"manifest":lower_hex(&a.manifest),
                "contributions":a.contributions.iter().map(|c|json!({"group":c.group,"partials":c.partials.len()})).collect::<Vec<_>>() }),
            Proof::Checkpoint(c) => json!({"kind":"checkpoint",
                "sha256":lower_hex(&sha256::Hash::hash(&c.encode().map_err(|_| Unavailable)?).to_byte_array()),
                "network":lower_hex(&c.network), "configuration":lower_hex(&c.configuration),
                "policy":lower_hex(&c.policy), "owner":lower_hex(&c.owner), "sequence":c.sequence,
                "timestamp":c.timestamp, "previous":lower_hex(&c.previous), "runtime":lower_hex(&c.runtime),
                "attempt":lower_hex(&c.attempt), "context":lower_hex(&c.context), "plan":lower_hex(&c.plan),
                "windows":c.windows.iter().map(|w|json!({"header":lower_hex(&w.header),"count":w.count,"unavailable":w.unavailable})).collect::<Vec<_>>(),
                "delta":c.delta.iter().map(|d|json!({"header":lower_hex(&d.header),"mask":d.mask})).collect::<Vec<_>>() }),
            Proof::Fragment(f) => {
                json!({"kind":"fragment", "author":f.author, "object":lower_hex(&f.object),
                "length":f.length, "index":f.index, "bytes":f.bytes.len(),
                "sha256":lower_hex(&sha256::Hash::hash(&f.bytes).to_byte_array())})
            }
        };
        Ok(
            json!({"event":lower_hex(&self.event), "logical":lower_hex(&self.logical),
            "wallet":lower_hex(&self.wallet), "author":lower_hex(&self.author),
            "txid":self.txid.to_string(), "sealed_at":self.sealed_at, "original_seat":self.original_seat, "proof":proof}),
        )
    }
}

struct State {
    invalid: bool,
    bytes: usize,
    records: BTreeMap<Id, Record>,
}
impl State {
    const fn new() -> Self {
        Self {
            invalid: false,
            bytes: 0,
            records: BTreeMap::new(),
        }
    }
    fn record(&mut self, record: Result<Option<Record>, Unavailable>) {
        if self.invalid {
            return;
        }
        let record = match record {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(_) => {
                self.invalid = true;
                return;
            }
        };
        if let Some(old) = self.records.get(&record.event) {
            self.invalid = old != &record;
            return;
        }
        if self.records.len() >= MAX_RECORDS || record.bytes > MAX_BYTES.saturating_sub(self.bytes)
        {
            self.invalid = true;
            return;
        }
        self.bytes += record.bytes;
        self.records.insert(record.event, record);
    }
    fn count(&self) -> Result<usize, Unavailable> {
        if self.invalid {
            Err(Unavailable)
        } else {
            Ok(self.records.len())
        }
    }
    fn snapshot(&self) -> Result<Vec<Record>, Unavailable> {
        self.count()?;
        Ok(self.records.values().cloned().collect())
    }
}

static OBSERVER: Mutex<State> = Mutex::new(State::new());

// `original_seat` is supplied only by build_original after validate_for checks
// the policy roster, author and publisher. A retained wrapper never gets it.
pub(crate) fn record(stream: &StreamKey, wallet: &Id, event: &Minted, original_seat: Option<u8>) {
    let record = open::open_minted_wrap(stream, wallet, event)
        .map_err(|_| Unavailable)
        .and_then(|opened| Record::opened(event.id, opened))
        .and_then(|record| match (record, original_seat) {
            (Some(mut record), Some(seat))
                if seat < 20 && matches!(record.proof, Proof::Checkpoint(_)) =>
            {
                record.original_seat = Some(seat);
                Ok(Some(record))
            }
            (record, None) => Ok(record),
            _ => Err(Unavailable),
        });
    if let Ok(mut state) = OBSERVER.lock() {
        state.record(record)
    }
}

fn snapshot() -> Result<Vec<Record>, Unavailable> {
    OBSERVER.lock().map_err(|_| Unavailable)?.snapshot()
}

/// Cheap generation binding for the non-shipping owner's queue observation.
pub(crate) fn count() -> Result<usize, Unavailable> {
    OBSERVER.lock().map_err(|_| Unavailable)?.count()
}

fn bounded(value: Value) -> Result<String, Unavailable> {
    let encoded = value.to_string();
    if encoded.len() > MAX_JSON {
        Err(Unavailable)
    } else {
        Ok(encoded)
    }
}

/// Atomic process history of supported public proof publications. Metadata only;
/// fragment contents stay inside the process for the canonical manifest reader.
pub fn snapshot_json() -> Result<String, Unavailable> {
    let records = snapshot()?;
    let rows = records
        .iter()
        .map(Record::json)
        .collect::<Result<Vec<_>, _>>()?;
    bounded(
        json!({"version":1,"complete":true,"total_publications":rows.len(),"publications":rows}),
    )
}

fn read_manifest(
    records: &[Record],
    wallet: Id,
    member: Id,
    seat: u8,
    object: Id,
) -> Result<(Manifest, Vec<Id>), Unavailable> {
    let mut parts = BTreeMap::new();
    let mut txid = None;
    let mut copies = Vec::new();
    for r in records
        .iter()
        .filter(|r| r.wallet == wallet && r.author == member)
    {
        let Proof::Fragment(f) = &r.proof else {
            continue;
        };
        if f.object != object {
            continue;
        }
        if f.author != seat || txid.is_some_and(|id| id != r.txid) {
            return Err(Unavailable);
        }
        txid = Some(r.txid);
        if parts
            .insert(f.index, f.clone())
            .is_some_and(|old| old != *f)
        {
            return Err(Unavailable);
        }
        copies.push(r.event);
    }
    let bytes = Fragment::assemble(seat, &parts.into_values().collect::<Vec<_>>())
        .map_err(|_| Unavailable)?;
    let manifest = Manifest::decode(&bytes).map_err(|_| Unavailable)?;
    if manifest.id().map_err(|_| Unavailable)? != object
        || manifest.proposal.proposer != seat
        || Some(manifest.proposal.txid().map_err(|_| Unavailable)?) != txid
        || manifest.offers.iter().any(|o| o.scope().wallet != wallet)
    {
        return Err(Unavailable);
    }
    Ok((manifest, copies))
}

/// Reassemble an exact public manifest using the existing canonical codec.
/// The caller must bind `member`/`seat` to the actual formation roster. This is
/// syntax and attribution evidence, not payment, nonce or partial-signature admission.
pub fn manifest_json(wallet: Id, member: Id, seat: u8, object: Id) -> Result<String, Unavailable> {
    let (manifest, copies) = read_manifest(&snapshot()?, wallet, member, seat, object)?;
    let offers = manifest
        .offers
        .iter()
        .map(|o| {
            let ManifestOffer::Tally(o) = o else {
                return Err(Unavailable);
            };
            let h = &o.header;
            Ok(
                json!({"header":lower_hex(&h.id().map_err(|_| Unavailable)?), "owner":h.owner,
            "owner_seal":lower_hex(&h.owner_seal), "proposer":h.proposer, "count":h.count,
            "network":lower_hex(&h.network), "configuration":lower_hex(&h.configuration),
            "policy":lower_hex(&h.policy), "generation":h.generation,
            "created_height":h.created_height,"created_block":lower_hex(&h.created_block),
            "expires_height":h.expires_height}),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let groups = manifest.groups.iter().map(|g|json!({"mask":g.mask,"inputs":g.inputs.iter().map(|i|
        i.others.iter().map(|r|json!({"offer":r.offer,"index":r.index})).collect::<Vec<_>>()).collect::<Vec<_>>()})).collect::<Vec<_>>();
    bounded(
        json!({"version":1,"wallet":lower_hex(&wallet),"member":lower_hex(&member),"author":seat,
        "manifest":lower_hex(&object),"txid":manifest.proposal.txid().map_err(|_| Unavailable)?.to_string(),
        "copies":copies.iter().map(|id|lower_hex(id)).collect::<Vec<_>>(),"offers":offers,"groups":groups}),
    )
}

#[cfg(test)]
#[path = "publication_observer_tests.rs"]
mod tests;
