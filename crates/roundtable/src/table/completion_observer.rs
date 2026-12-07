//! Scoped native qualification of public evidence before ordinary cleanup.
use crate::motion::{
    sign_protocol::{Approval, Manifest},
    signing_context::{Checked, VerifiedApproval, VerifiedCompletion},
};
use bitcoin::hashes::{sha256, Hash};
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Clone)]
pub(crate) struct Evidence {
    pub(crate) manifest: Manifest,
    pub(crate) approvals: Vec<(u8, Approval)>,
}

type Key = ([u8; 32], [u8; 32]);
static CAPTURE: Mutex<Option<BTreeMap<Key, Evidence>>> = Mutex::new(None);

/// One process-wide capture, including the fixture's actual relay workers.
/// Dropping it releases every retained public original.
pub struct Capture(());
impl Capture {
    /// Start an exclusive capture for one native qualification schedule.
    pub fn start() -> Self {
        let mut capture = CAPTURE.lock().unwrap();
        assert!(
            capture.is_none(),
            "public completion capture is already owned"
        );
        *capture = Some(BTreeMap::new());
        Self(())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        *CAPTURE.lock().unwrap() = None;
    }
}

pub(crate) fn record(
    checked: &Checked,
    approvals: &[VerifiedApproval],
    completion: &VerifiedCompletion,
) {
    let mut capture = CAPTURE.lock().unwrap();
    let Some(capture) = capture.as_mut() else {
        return;
    };
    let public_digest = sha256::Hash::hash(&completion.psbt().serialize()).to_byte_array();
    capture
        .entry((checked.id(), public_digest))
        .or_insert_with(|| Evidence {
            manifest: checked.manifest().clone(),
            approvals: approvals
                .iter()
                .map(|proof| {
                    let approval = proof.approval();
                    (approval.author, approval.clone())
                })
                .collect(),
        });
    assert!(
        capture.len() <= 64,
        "native completion fixture exceeded its capture bound"
    );
}

pub(crate) fn evidence(txid: &bitcoin::Txid) -> Vec<Evidence> {
    CAPTURE
        .lock()
        .unwrap()
        .as_ref()
        .into_iter()
        .flat_map(|capture| capture.values())
        .filter(|evidence| evidence.manifest.proposal.txid().ok().as_ref() == Some(txid))
        .cloned()
        .collect()
}
