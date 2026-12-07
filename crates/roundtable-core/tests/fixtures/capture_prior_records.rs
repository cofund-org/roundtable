//! Capture logical-format vectors from the pre-extraction native implementation.
//! This file is injected only into a disposable archive of source 26d77036.
//! The examples contain synthetic public metadata and no signing permission.
use crate::{motion::{nonce_window, sign_protocol::Plan, tally_checkpoint, tally_nonce, tally_policy},
    store::{blob_format::{self, BlobRef, Kind}, nonce_domain, nonce_windows, tally_checkpoints, tally_policies, tally_private, tally_supply}};
use bitcoin::{hex::FromHex, secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey}};
use serde::Serialize;
use serde_json::{json, Value};

fn snapshot(rows: &mut Vec<Value>, kind: &str, label: &str, value: &impl Serialize) {
    rows.push(json!({"kind":kind,"label":label,"json":String::from_utf8(serde_json::to_vec(value).unwrap()).unwrap()}));
}
fn record(rows: &mut Vec<Value>, kind: &str, label: &str, bytes: Vec<u8>, debug: String) {
    rows.push(json!({"kind":kind,"label":label,"bytes":bytes,"debug":debug}));
}
fn head(cp: &tally_checkpoint::Checkpoint, event: [u8;32], history: [u8;32]) -> tally_checkpoints::Head {
    let (reference, _) = blob_format::encode(history, tally_checkpoints::Head::execution(event),
        Kind::TallyCheckpoint, b"synthetic original: codec fixture only").unwrap();
    let value = serde_json::from_value(json!({"event":event,"state":cp.encode().unwrap(),"original":reference})).unwrap();
    tally_checkpoints::Head::validate(&value).unwrap();
    value
}
#[test]
fn capture_prior_logical_records() {
    let vectors: Value = serde_json::from_str(include_str!("../../tests/fixtures/tally/p0-vectors.json")).unwrap();
    let profile = &vectors["profiles"][0];
    let mut policy = tally_policy::Policy::decode(&Vec::<u8>::from_hex(profile["policy_bytes"].as_str().unwrap()).unwrap()).unwrap();
    let owner=Keypair::from_secret_key(&Secp256k1::new(),&SecretKey::from_slice(&[73;32]).unwrap());
    policy.roster[1].0=owner.x_only_public_key().0.serialize();
    policy.validate().unwrap();
    let mut rows = Vec::new();
    let mut records = Vec::new();
    let mut allocation = nonce_windows::Index::default();
    allocation.absorb(&nonce_windows::Record::AllocationInitialized).unwrap();
    let mut descriptor = nonce_window::fixture();
    descriptor.generation = (1u64<<53)+17;
    allocation.absorb(&nonce_windows::Record::Opened(descriptor.clone())).unwrap();
    snapshot(&mut rows,"nonce_windows","opened-large-generation",&allocation);
    allocation.absorb(&nonce_windows::Record::Claimed{window:descriptor.id(),claim:nonce_windows::Claim{mask:0x8000_0001,owner:[61;32],transcript:[62;32]}}).unwrap();
    snapshot(&mut rows,"nonce_windows","claimed-first-and-last-bit",&allocation);
    allocation.absorb(&nonce_windows::Record::Skipped{window:descriptor.id(),mask:4}).unwrap();
    snapshot(&mut rows,"nonce_windows","skipped",&allocation);
    allocation.absorb(&nonce_windows::Record::Retired{window:descriptor.id(),reason:nonce_windows::Retirement::MarkerMissing}).unwrap();
    snapshot(&mut rows,"nonce_windows","retired",&allocation);
    allocation.absorb(&nonce_windows::Record::Cleaned{window:descriptor.id()}).unwrap();
    snapshot(&mut rows,"nonce_windows","cleaned-keeps-generation",&allocation);

    let mut domains = nonce_domain::Index::default();
    let domain = [22;32];
    domains.absorb(&nonce_domain::Record {scope:[21;32],domain,sealed:BlobRef{history:policy.history,
        execution:domain,kind:Kind::NonceDomain,length:200,digest:[23;32]}}).unwrap();
    snapshot(&mut rows,"nonce_domain","sealed-reference",&domains);

    let header = tally_nonce::Header {scheme:nonce_window::Scheme::Musig2,owner:1,proposer:0,count:2,
        network:policy.network,wallet:policy.wallet,configuration:policy.configuration,
        owner_seal:policy.roster[1].0,publisher:policy.roster[1].1,history:policy.history,
        domain:[31;32],policy:policy.id().unwrap(),salt:[32;32],generation:(1u64<<53)+19,
        anchor:1_700_000_000,created_height:100,created_block:[33;32],expires_height:676};
    header.validate_for(&policy).unwrap();
    let pairs = (0u8..2).map(|i| {
        let mut pair = [0;66];
        for half in 0..2 {
            let secret=SecretKey::from_slice(&[i*2+half as u8+1;32]).unwrap();
            pair[half*33..half*33+33].copy_from_slice(&PublicKey::from_secret_key(&Secp256k1::new(),&secret).serialize());
        }
        pair
    }).collect();
    let mut offer = tally_nonce::Offer {header:header.clone(),pairs,tags:vec![[71;32],[72;32]],signature:[0;64]};
    let digest=crate::motion::tally_codec::tagged(b"Roundtable/Tally/v2/offer", &offer.unsigned().unwrap());
    offer.signature=Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(digest),&owner).serialize();
    offer.verify().unwrap();
    let id = header.id().unwrap();
    let desc=nonce_window::Descriptor {scope:tally_supply::scope(&header),installation:[41;32],
        generation:header.generation,salt:header.salt,count:header.count};
    let mut allocations = nonce_windows::Index::default();
    allocations.absorb(&nonce_windows::Record::AllocationInitialized).unwrap();
    allocations.absorb(&nonce_windows::Record::Opened(desc.clone())).unwrap();
    let mut checkpoints=tally_checkpoints::Index::default();
    let mut supply=tally_supply::Index::default();
    let generated=tally_supply::Record::Generated{offer:offer.encode().unwrap(),allocation:desc.id(),runtime:[42;32]};
    supply.absorb(&generated,&allocations,&checkpoints).unwrap();
    record(&mut records,"supply","generated",generated.encode().unwrap(),format!("{generated:?}"));
    snapshot(&mut rows,"supply","generated",&supply);

    let mut cp=tally_checkpoint::Checkpoint::decode(&Vec::<u8>::from_hex(profile["checkpoint_bytes"].as_str().unwrap()).unwrap()).unwrap();
    cp.policy=policy.id().unwrap();cp.owner=policy.roster[1].0;
    cp.windows=vec![tally_checkpoint::Window{header:id,count:2,unavailable:0}];cp.delta.clear();cp.context=[0;32];cp.plan=[0;32];
    let a=head(&cp,[51;32],policy.history);
    for r in [tally_checkpoints::Record::Prepared(a.clone()),tally_checkpoints::Record::Confirmed{scope:a.scope().unwrap(),event:a.event()}] {
        checkpoints.absorb(&r).unwrap();
        record(&mut records,"checkpoint","activation",r.encode().unwrap(),format!("{r:?}"));
    }
    snapshot(&mut rows,"checkpoints","confirmed-activation",&checkpoints);
    let activated=tally_supply::Record::Activated{header:id,checkpoint:a.event()};
    supply.absorb(&activated,&allocations,&checkpoints).unwrap();
    record(&mut records,"supply","activated",activated.encode().unwrap(),format!("{activated:?}"));
    snapshot(&mut rows,"supply","activated",&supply);
    let mut omitted=cp.clone();omitted.sequence+=1;omitted.timestamp+=1;omitted.previous=cp.digest().unwrap();
    omitted.windows.clear();omitted.attempt=[55;32];
    let r=head(&omitted,[52;32],policy.history);
    let observed=tally_checkpoints::Record::Observed(r.clone());
    checkpoints.absorb(&observed).unwrap();
    record(&mut records,"checkpoint","observed-omission",observed.encode().unwrap(),format!("{observed:?}"));
    snapshot(&mut rows,"checkpoints","activation-and-omission",&checkpoints);
    supply.windows.get_mut(&id).unwrap().retired=true;
    supply.notices.insert(id,tally_supply::Notice{activation:a,retirement:r.clone()});
    assert!(supply.valid());
    snapshot(&mut rows,"supply","retirement-proof-obligation",&supply);
    let notice=tally_supply::Record::NoticeAccepted{header:id,retirement:r.event()};
    supply.absorb(&notice,&allocations,&checkpoints).unwrap();
    record(&mut records,"supply","notice-accepted",notice.encode().unwrap(),format!("{notice:?}"));
    snapshot(&mut rows,"supply","notice-accepted",&supply);

    let mut policies=tally_policies::Index::default();
    policies.policies.insert(policy.id().unwrap(),policy.encode().unwrap());
    let mut next=policy.clone();next.relays=vec!["wss://replacement.example/".into()];
    let pending=tally_policies::Pending {from:policy.id().unwrap(),owner:1,target:next.encode().unwrap()};
    policies.begin(&policy,&pending).unwrap();
    snapshot(&mut rows,"policies","pending-relay-policy-change",&policies);
    for r in [tally_policies::Record::Begin(pending),tally_policies::Record::Finished{from:policy.id().unwrap(),target:next.id().unwrap(),checkpoint:r.event()}] {
        record(&mut records,"policy","transition",r.encode().unwrap(),format!("{r:?}"));
    }

    let plan=Plan{manifest:[81;32],facts:[82;32],author:1,groups:vec![3],claims:vec![([83;16],0x30)]};
    let act=plan.id().unwrap();
    let mut private=tally_private::State {runtime:[84;32],attempt:[85;32],policy:policy.id().unwrap(),owner:policy.roster[1].0,
        bindings:vec![tally_private::Binding{header:[83;32],allocation:[86;16],mask:0x30}],
        components:vec![tally_private::Component{group:3,input:0,binding:0,index:4},tally_private::Component{group:3,input:1,binding:0,index:5}],confirmed:None,entered:0,saved:vec![]};
    assert!(private.valid(&plan));
    snapshot(&mut rows,"plan","immutable-plan",&plan);
    snapshot(&mut rows,"private","bound",&private);
    let bound=tally_private::Record::Bound{act,state:Box::new(private.clone())};
    record(&mut records,"private","bound",bound.encode().unwrap(),format!("{bound:?}"));
    for (label,r) in [
        ("confirmed",tally_private::Record::Confirmed{act,event:[87;32]}),
        ("entering",tally_private::Record::Entering{act,ordinal:0}),
        ("saved-first",tally_private::Record::Saved{act,ordinal:0,partial:[88;32]}),
        ("entering-second",tally_private::Record::Entering{act,ordinal:1}),
        ("saved-whole-vector",tally_private::Record::Saved{act,ordinal:1,partial:[90;32]}),
    ] {
        private.apply(&r).unwrap();assert!(private.valid(&plan));
        record(&mut records,"private",label,r.encode().unwrap(),format!("{r:?}"));
        snapshot(&mut rows,"private",label,&private);
    }
    assert!(private.complete());
    let output=json!({"source_commit":"26d77036815a9307dd943f1817a365ef4191efcc",
        "scope":"Frozen native logical values and record bytes. Synthetic metadata, not authenticated originals or signing permission.",
        "snapshots":rows,"records":records});
    let path=std::env::var("MDK_CAPTURE_LOGICAL_VALUES").unwrap();
    assert!(!std::path::Path::new(&path).exists(),"never replace an existing corpus");
    std::fs::write(path,serde_json::to_vec_pretty(&output).unwrap()).unwrap();
}
