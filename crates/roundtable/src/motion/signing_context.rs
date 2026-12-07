//! Cryptographic interpretation of one immutable signing manifest.
//!
//! Wallet/chain facts and key derivations are local. Offers supply only public
//! nonce pairs. A checked manifest owns immutable native signing sessions; an
//! incoming contribution cannot replace their nonce map or signer set.
use super::key_path::KeyPathPolicy;
use super::nonce_window::{Descriptor, Id, Offer, Scheme, Scope};
use super::sign_protocol::{self, Approval, Group, Input as WireInput, Manifest, Proposal};
use super::signing_layout::{self, Group as LayoutGroup, Profile};
use crate::socket::seams::Entropy;
use crate::wallet_signer::{FrostNonce, FrostWallet};
use crate::wallet_signer::{MusigNonce, WalletAccount};
use bitcoin::hashes::{hmac, sha256, Hash, HashEngine};
use bitcoin::secp256k1::{PublicKey, SecretKey};
use bitcoin::{Psbt, Transaction};
use roundtable_core::spend_verification::script::{musig2, InputEvidence, Keychain};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Binding,
    Proof,
    Crypto,
    Entropy,
    Encoding,
}

#[derive(Clone, Copy)]
pub(crate) enum Secret<'a> {
    Musig2(&'a dyn WalletAccount),
    Frost(&'a dyn FrostWallet),
}

enum Nonce {
    Musig2(Box<dyn MusigNonce>),
    Frost(Box<dyn FrostNonce>),
}
impl Nonce {
    fn public(&self) -> [u8; 66] {
        match self {
            Self::Musig2(n) => n.public(),
            Self::Frost(n) => n.public(),
        }
    }
}

/// Preprocessing holds no transaction and grants no signing authority. Its only
/// public operation derives an owner-authenticated window. Secret derivation is
/// private to this module and approval signing additionally requires a permit.
pub(crate) struct Preprocessor<'a> {
    backend: KeyPathPolicy,
    author: u8,
    seal: &'a SecretKey,
    secret: Secret<'a>,
}
impl<'a> Preprocessor<'a> {
    pub fn musig2(
        policy: &musig2::RangedMusig2,
        author: u8,
        seal: &'a SecretKey,
        secret: &'a dyn WalletAccount,
    ) -> Self {
        Self {
            backend: KeyPathPolicy::Musig2(policy.clone()),
            author,
            seal,
            secret: Secret::Musig2(secret),
        }
    }
    pub fn frost(
        policy: &roundtable_core::spend_verification::script::frost::RangedFrost,
        author: u8,
        seal: &'a SecretKey,
        share: &'a dyn FrostWallet,
    ) -> Self {
        Self {
            backend: KeyPathPolicy::Frost(policy.clone()),
            author,
            seal,
            secret: Secret::Frost(share),
        }
    }
    fn nonce(&self, descriptor: &Descriptor, index: u8) -> Result<Nonce, Error> {
        use bitcoin::secp256k1::Secp256k1;
        if !descriptor.valid()
            || index >= descriptor.count
            || descriptor.scope.proposer == self.author
            || descriptor.scope.owner
                != self.seal.x_only_public_key(&Secp256k1::new()).0.serialize()
        {
            return Err(Error::Binding);
        }
        let mut extra = b"Roundtable/FixedPreprocessing/v1".to_vec();
        extra.extend(descriptor.commitment());
        extra.push(index);
        let key = zeroize::Zeroizing::new(self.seal.secret_bytes());
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(key.as_ref());
        engine.input(&extra);
        let seed = zeroize::Zeroizing::new(hmac::Hmac::from_engine(engine).to_byte_array());
        self.backend_nonce(
            descriptor.scope.scheme,
            descriptor.scope.proposer,
            &seed,
            &extra,
        )
    }
    fn backend_nonce(
        &self,
        scheme: Scheme,
        proposer: u8,
        seed: &[u8; 32],
        extra: &[u8],
    ) -> Result<Nonce, Error> {
        use bitcoin::secp256k1::Secp256k1;
        match (&self.backend, self.secret) {
            (KeyPathPolicy::Musig2(policy), Secret::Musig2(secret)) => {
                if scheme != Scheme::Musig2
                    || usize::from(proposer) >= policy.signer_count()
                    || policy
                        .account_cosigners()
                        .get(usize::from(self.author))
                        .is_none_or(|c| c.account_xpub().public_key != secret.public_key())
                {
                    return Err(Error::Binding);
                }
                secret
                    .nonce(*seed, extra, None)
                    .map(Nonce::Musig2)
                    .map_err(|_| Error::Crypto)
            }
            (KeyPathPolicy::Frost(policy), Secret::Frost(share)) => {
                if scheme != Scheme::Frost || usize::from(proposer) >= policy.signer_count() {
                    return Err(Error::Binding);
                }
                let info = policy.threshold_info();
                if info.public_shares().get(usize::from(self.author)) != Some(&share.public_share())
                {
                    return Err(Error::Binding);
                }
                let mut key = info.root();
                key[0] = 2;
                share
                    .nonce(*seed, extra, key, None)
                    .map(Nonce::Frost)
                    .map_err(|_| Error::Crypto)
            }
            #[allow(unreachable_patterns)]
            _ => Err(Error::Binding),
        }
    }
    pub fn offer(&self, descriptor: Descriptor) -> Result<Offer, Error> {
        if !descriptor.valid() {
            return Err(Error::Binding);
        }
        let nonces = (0..descriptor.count)
            .map(|i| self.nonce(&descriptor, i).map(|n| n.public()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut offer = Offer {
            descriptor,
            nonces,
            signature: [0; 64],
        };
        let secp = bitcoin::secp256k1::Secp256k1::new();
        offer.signature = secp
            .sign_schnorr_no_aux_rand(
                &bitcoin::secp256k1::Message::from_digest(
                    offer.commitment().ok_or(Error::Encoding)?,
                ),
                &bitcoin::secp256k1::Keypair::from_secret_key(&secp, self.seal),
            )
            .serialize();
        // This device's own window: the owner is its seal key, not the descriptor's claim.
        let expected = Scope {
            owner: self.seal.x_only_public_key(&secp).0.serialize(),
            ..offer.descriptor.scope.clone()
        };
        if !offer.verify(&expected) {
            return Err(Error::Proof);
        }
        Ok(offer)
    }
}
#[derive(Clone)]
struct Input {
    keychain: Keychain,
    index: u32,
    message: Id,
}

#[derive(Clone)]
pub(crate) struct Context {
    profile: Profile,
    backend: KeyPathPolicy,
    unsigned: Transaction,
    canonical: Psbt,
    inputs: Vec<Input>,
    groups: Vec<u32>,
    facts: Id,
    payment_facts: Id,
    baseline: Id,
}

enum Session {
    Musig2(musig2::Session),
    Frost(roundtable_core::spend_verification::frost::Session),
}
impl Session {
    fn sign(&self, seat: u8, nonce: Nonce) -> Result<[u8; 32], Error> {
        self.sign_observed(
            seat,
            nonce,
            #[cfg(any(test, feature = "test-support"))]
            None,
            #[cfg(any(test, feature = "test-support"))]
            None,
        )
    }
    fn sign_observed(
        &self,
        seat: u8,
        nonce: Nonce,
        #[cfg(any(test, feature = "test-support"))] proposer: Option<
            crate::table::cut::proposer::Component,
        >,
        #[cfg(any(test, feature = "test-support"))]
        cosigner: Option<crate::table::cut::nonce_resources::Component>,
    ) -> Result<[u8; 32], Error> {
        #[cfg(any(test, feature = "test-support"))]
        let observed_nonce = nonce.public();
        #[cfg(any(test, feature = "test-support"))]
        let mut cosigner_ticket = None;
        #[cfg(test)]
        let mut observed_start = None;
        let before_sign = || {
            #[cfg(test)]
            private_entry_observer::record(seat, observed_nonce);
            #[cfg(any(test, feature = "test-support"))]
            if let Some(component) = &proposer {
                component.entered();
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                cosigner_ticket = cosigner.and_then(|c| c.entered(seat, observed_nonce));
            }
            #[cfg(test)]
            {
                observed_start = private_entry_observer::started();
            }
        };
        // The wallet chose its signing key when it issued the one-use handle.
        // Observe entry only after binding its scheme to this public session.
        let result = match (self, nonce) {
            (Self::Musig2(session), Nonce::Musig2(handle)) => {
                before_sign();
                handle.sign(seat, session)
            }
            (Self::Frost(session), Nonce::Frost(handle)) => {
                before_sign();
                handle.sign(seat, session)
            }
            #[allow(unreachable_patterns)]
            _ => return Err(Error::Binding),
        }
        .map_err(|_| Error::Crypto)?;
        self.verify(seat, result)?;
        #[cfg(test)]
        private_entry_observer::verified(seat, observed_nonce, observed_start);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(ticket) = cosigner_ticket {
            ticket.verified();
        }
        #[cfg(any(test, feature = "test-support"))]
        if let Some(component) = &proposer {
            component.computed();
        }
        Ok(result)
    }
    fn verify(&self, seat: u8, partial: [u8; 32]) -> Result<(), Error> {
        match self {
            Self::Musig2(s) => s.verify_partial(seat, partial).map_err(|_| Error::Crypto),
            Self::Frost(s) => s
                .verify_partial(u32::from(seat), partial)
                .map_err(|_| Error::Crypto),
        }
    }
    fn aggregate(&self, partials: &[(u8, [u8; 32])]) -> Result<[u8; 64], Error> {
        match self {
            Self::Musig2(s) => s.aggregate(partials).map_err(|_| Error::Crypto),
            Self::Frost(s) => s
                .aggregate(
                    &partials
                        .iter()
                        .map(|(s, p)| (u32::from(*s), *p))
                        .collect::<Vec<_>>(),
                )
                .map_err(|_| Error::Crypto),
        }
    }
}

/// All sessions and proposer contributions have been checked against local facts.
/// This grants no user approval or durable nonce-use permission.
pub(crate) struct Checked {
    manifest: Manifest,
    manifest_bytes: Vec<u8>,
    profile: Profile,
    facts: Id,
    payment_facts: Id,
    baseline: Id,
    canonical: Psbt,
    id: Id,
    sessions: BTreeMap<(u32, u8), Session>,
    // One successful public approval per authenticated seat on this exact
    // immutable context. Each observation must still find its public source.
    observed_approvals: std::sync::Mutex<BTreeMap<u8, Approval>>,
}

/// The exact public allocation chosen by the proposer, before nonce generation.
/// Zero proposer fields are a storage template, never a valid wire manifest.
#[derive(Clone)]
pub(crate) struct PreparedProposal {
    template: Manifest,
    facts: Id,
    payment_facts: Id,
    baseline: Id,
    profile: Profile,
}
impl PreparedProposal {
    pub(crate) fn encode(&self) -> Result<Vec<u8>, Error> {
        self.template.encode().map_err(|_| Error::Encoding)
    }
    pub(crate) fn id(&self) -> Result<Id, Error> {
        let mut bytes = self.facts.to_vec();
        bytes.extend(self.encode()?);
        Ok(sign_protocol::digest(b"proposer-plan", &bytes))
    }
    pub(crate) fn review(&self) -> Result<Id, Error> {
        Ok(sign_protocol::payment_review(self.payment_facts))
    }
    pub(crate) fn baseline(&self) -> Id {
        self.baseline
    }
    pub(crate) fn facts(&self) -> Id {
        self.facts
    }
    pub(crate) fn payment_facts(&self) -> Id {
        self.payment_facts
    }
    pub(crate) fn profile(&self) -> &Profile {
        &self.profile
    }
    pub(crate) fn txid(&self) -> Result<bitcoin::Txid, Error> {
        self.template.proposal.txid().map_err(|_| Error::Encoding)
    }
    pub(crate) fn group_masks(&self) -> impl Iterator<Item = u32> + '_ {
        self.template.groups.iter().map(|g| g.mask)
    }
    pub(crate) fn allocations(
        &self,
    ) -> Result<Vec<(u8, super::nonce_window::WindowId, u32)>, Error> {
        let claims = self
            .template
            .validate_layout(&self.profile, self.profile.proposer)
            .map_err(|_| Error::Binding)?;
        Ok(claims
            .into_iter()
            .flat_map(|(seat, windows)| windows.into_iter().map(move |(id, mask)| (seat, id, mask)))
            .collect())
    }
    pub(crate) fn matches(&self, signed: &Checked) -> bool {
        let mut candidate = signed.manifest.clone();
        for group in &mut candidate.groups {
            for input in &mut group.inputs {
                input.proposer_nonce = [0; 66];
                input.proposer_partial = [0; 32];
            }
        }
        signed.facts == self.facts && signed.baseline == self.baseline && candidate == self.template
    }
}

/// A complete contribution vector, cryptographically checked for its source
/// seat. The caller must retain the authenticated original for attribution.
pub(crate) struct VerifiedApproval {
    approval: Approval,
    facts: Id,
}

/// Complete Bitcoin evidence, independently checked using local coins and
/// output keys. It conveys no local approval or private-signing permission.
pub(crate) struct VerifiedCompletion {
    wallet: Id,
    configuration: Id,
    baseline: Id,
    psbt: Psbt,
}
impl VerifiedCompletion {
    pub(crate) fn wallet(&self) -> Id {
        self.wallet
    }
    pub(crate) fn configuration(&self) -> Id {
        self.configuration
    }
    pub(crate) fn baseline(&self) -> Id {
        self.baseline
    }
    pub(crate) fn psbt(&self) -> &Psbt {
        &self.psbt
    }
}

#[path = "aggregation.rs"]
mod aggregation;
pub(crate) use aggregation::Aggregation;

#[cfg(test)]
#[path = "approval_verification_observer.rs"]
pub(crate) mod approval_verification_observer;

#[path = "approval_check.rs"]
mod approval_check;
pub(crate) use approval_check::ApprovalCheck;
pub(crate) use approval_check::{ApprovalCursor, PublicContext};

#[path = "manifest_check.rs"]
mod manifest_check;
pub(crate) use manifest_check::ManifestCheck;

impl Context {
    pub fn for_policy(
        profile: Profile,
        network: crate::Network,
        policy: KeyPathPolicy,
        held: &super::HeldKeyPath,
    ) -> Result<Self, Error> {
        let (signers, chain) = match &policy {
            KeyPathPolicy::Musig2(p) => (p.signer_count(), p.network()),
            KeyPathPolicy::Frost(p) => (p.signer_count(), p.network()),
        };
        if profile.scheme != policy.scheme()
            || profile.owners.len() != signers
            || u16::from(profile.threshold) != policy.threshold()
            || network.bitcoin() != chain
        {
            return Err(Error::Binding);
        }
        let key_material = match &policy {
            KeyPathPolicy::Musig2(p) => {
                let mut bytes = p.aggregate_xpub().encode().to_vec();
                for account in p.account_cosigners() {
                    bytes.extend(account.account_xpub().encode());
                }
                bytes
            }
            KeyPathPolicy::Frost(p) => {
                let info = p.threshold_info();
                let mut bytes = info.threshold().to_be_bytes().to_vec();
                bytes.extend(info.root());
                for share in info.public_shares() {
                    bytes.extend(share);
                }
                bytes
            }
        };
        let messages = super::key_path::signature_messages(&held.psbt.unsigned_tx, &held.evidence)
            .map_err(|_| Error::Binding)?;
        Self::new(
            profile,
            network,
            policy,
            &held.psbt,
            &held.evidence,
            messages,
            key_material,
        )
    }

    fn new(
        profile: Profile,
        network: crate::Network,
        backend: KeyPathPolicy,
        psbt: &Psbt,
        evidence: &[InputEvidence],
        messages: Vec<Id>,
        key_material: Vec<u8>,
    ) -> Result<Self, Error> {
        let groups = profile.groups().map_err(|_| Error::Binding)?;
        if evidence.len() != usize::from(profile.inputs)
            || evidence.len() != psbt.unsigned_tx.input.len()
            || messages.len() != evidence.len()
            || psbt
                .unsigned_tx
                .input
                .iter()
                .map(|i| i.previous_output)
                .collect::<BTreeSet<_>>()
                .len()
                != evidence.len()
        {
            return Err(Error::Binding);
        }
        let chain = network.negotiation_chain();
        let mut facts = vec![
            chain.network,
            match profile.scheme {
                Scheme::Musig2 => 1,
                Scheme::Frost => 2,
            },
        ];
        facts.extend(chain.genesis);
        facts.extend((chain.signet_challenge.len() as u32).to_be_bytes());
        facts.extend(chain.signet_challenge);
        facts.extend(profile.wallet);
        facts.extend(profile.configuration);
        let proposer_offset = facts.len();
        facts.push(profile.proposer);
        facts.push(profile.threshold);
        facts.push(profile.owners.len() as u8);
        for owner in &profile.owners {
            facts.extend(owner);
        }
        let baseline = super::key_path::baseline_commitment(&psbt.unsigned_tx, evidence);
        facts.extend(baseline);
        facts.extend((key_material.len() as u32).to_be_bytes());
        facts.extend(key_material);
        let mut inputs = Vec::with_capacity(evidence.len());
        for (index, (e, message)) in evidence.iter().zip(messages).enumerate() {
            if e.input_index() as usize != index
                || e.outpoint() != psbt.unsigned_tx.input[index].previous_output
            {
                return Err(Error::Binding);
            }
            let script = match &backend {
                KeyPathPolicy::Musig2(p) => p
                    .script_pubkey(e.keychain(), e.derivation_index())
                    .map_err(|_| Error::Binding)?,
                KeyPathPolicy::Frost(p) => p
                    .script_pubkey(e.keychain(), e.derivation_index())
                    .map_err(|_| Error::Binding)?,
            };
            if script != e.txout().script_pubkey {
                return Err(Error::Binding);
            }
            // Bind the actual signing-key context as well as its derivation
            // path. In particular, a final x-only key alone does not encode
            // accumulated parity and tweak state.
            let key_context = match &backend {
                KeyPathPolicy::Musig2(p) => p
                    .signing_context(e.keychain(), e.derivation_index())
                    .map_err(|_| Error::Crypto)?
                    .serialize(),
                KeyPathPolicy::Frost(p) => {
                    let (tweaks, key) = p
                        .signing_tweaks_and_key(e.keychain(), e.derivation_index())
                        .map_err(|_| Error::Crypto)?;
                    let mut encoded = key.to_vec();
                    encoded.extend((tweaks.len() as u32).to_be_bytes());
                    for tweak in tweaks {
                        encoded.push(u8::from(tweak.xonly));
                        encoded.extend(tweak.scalar);
                    }
                    encoded
                }
            };
            facts.extend((key_context.len() as u32).to_be_bytes());
            facts.extend(key_context);
            facts.extend(message);
            inputs.push(Input {
                keychain: e.keychain(),
                index: e.derivation_index(),
                message,
            });
        }
        let mut payment_facts = facts.clone();
        payment_facts.remove(proposer_offset);
        let payment_facts = sign_protocol::digest(b"payment-facts", &payment_facts);
        Ok(Self {
            profile,
            backend,
            payment_facts,
            unsigned: psbt.unsigned_tx.clone(),
            canonical: psbt.clone(),
            inputs,
            groups,
            facts: sign_protocol::digest(b"local-facts", &facts),
            baseline,
        })
    }

    pub(crate) fn payment_review(&self) -> Id {
        sign_protocol::payment_review(self.payment_facts)
    }
    pub fn facts(&self) -> Id {
        self.facts
    }

    /// Equality of the public verification inputs, never signing permission.
    /// Facts bind network, roster, key/tweak context, coins and messages. Keep
    /// canonical PSBT equality too: non-signing metadata affects bounded output
    /// validation even when the transaction and signing facts are identical.
    pub(crate) fn same_observed_context(&self, other: &Context) -> bool {
        self.public_inputs() == other.public_inputs()
    }

    fn public_inputs(&self) -> (&Profile, Id, Id, Id, &Psbt) {
        (
            &self.profile,
            self.facts,
            self.payment_facts,
            self.baseline,
            &self.canonical,
        )
    }

    pub(crate) fn matches_checked_context(&self, checked: &Checked) -> bool {
        self.public_inputs()
            == (
                &checked.profile,
                checked.facts,
                checked.payment_facts,
                checked.baseline,
                &checked.canonical,
            )
    }

    /// Import only final signatures. All transaction/coin facts and output
    /// metadata in the stored result come from the locally held canonical PSBT.
    pub(crate) fn verify_completion(&self, incoming: &Psbt) -> Result<VerifiedCompletion, Error> {
        use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
        if incoming.unsigned_tx != self.unsigned || incoming.inputs.len() != self.inputs.len() {
            return Err(Error::Binding);
        }
        let secp = Secp256k1::verification_only();
        let mut psbt = self.canonical.clone();
        for (index, input) in incoming.inputs.iter().enumerate() {
            let signature = input.tap_key_sig.ok_or(Error::Proof)?;
            if signature.sighash_type != bitcoin::TapSighashType::Default {
                return Err(Error::Proof);
            }
            let coin = psbt.inputs[index]
                .witness_utxo
                .as_ref()
                .ok_or(Error::Binding)?;
            let script = coin.script_pubkey.as_bytes();
            if script.len() != 34 || script[..2] != [0x51, 0x20] {
                return Err(Error::Binding);
            }
            let key = XOnlyPublicKey::from_slice(&script[2..]).map_err(|_| Error::Binding)?;
            secp.verify_schnorr(
                &signature.signature,
                &Message::from_digest(self.inputs[index].message),
                &key,
            )
            .map_err(|_| Error::Proof)?;
            psbt.inputs[index].tap_key_sig = Some(signature);
        }
        Ok(VerifiedCompletion {
            wallet: self.profile.wallet,
            configuration: self.profile.configuration,
            baseline: self.baseline,
            psbt,
        })
    }
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    fn proposal_matches(&self, proposal: &Proposal) -> Result<(), Error> {
        proposal.txid().map_err(|_| Error::Encoding)?;
        if proposal.proposer != self.profile.proposer
            || Psbt::deserialize(&proposal.psbt)
                .map_err(|_| Error::Encoding)?
                .unsigned_tx
                != self.unsigned
        {
            return Err(Error::Binding);
        }
        // A private signing act must already have a bounded completion route.
        // Size the locally reconstructed PSBT, including every final signature
        // and the largest permitted header, before creating or claiming nonces.
        let mut final_shape = self.canonical.clone();
        let placeholder =
            bitcoin::taproot::Signature::from_slice(&[0; 64]).map_err(|_| Error::Encoding)?;
        for input in &mut final_shape.inputs {
            input.tap_key_sig = Some(placeholder);
        }
        crate::envelope::payload::Payload::PsbtWithTerms {
            wallet_id: self.profile.wallet,
            unsigned_txid: self.unsigned.compute_txid(),
            proposer_slot: self.profile.proposer,
            memo: "x".repeat(crate::envelope::payload::MAX_MEMO_BYTES),
            replaces: Some(self.unsigned.compute_txid()),
            psbt: final_shape.serialize(),
            origin_stamp: vec![0; crate::table::proposal_lifecycle::MAX_ORIGIN_STAMP_BYTES],
        }
        .encode()
        .map_err(|_| Error::Encoding)?;
        Ok(())
    }

    fn session(&self, mask: u32, input: u8, nonces: &[(u8, [u8; 66])]) -> Result<Session, Error> {
        if !self.groups.contains(&mask) {
            return Err(Error::Binding);
        }
        let i = self.inputs.get(usize::from(input)).ok_or(Error::Binding)?;
        let expected = (0..self.profile.owners.len() as u8)
            .filter(|s| mask & (1 << s) != 0)
            .collect::<Vec<_>>();
        if nonces.iter().map(|(s, _)| *s).collect::<Vec<_>>() != expected {
            return Err(Error::Binding);
        }
        match &self.backend {
            KeyPathPolicy::Musig2(p) => Ok(Session::Musig2(
                musig2::Session::new(
                    p,
                    i.keychain,
                    i.index,
                    &nonces.iter().map(|(_, n)| *n).collect::<Vec<_>>(),
                    i.message,
                )
                .map_err(|_| Error::Crypto)?,
            )),
            KeyPathPolicy::Frost(p) => {
                let nonces = nonces
                    .iter()
                    .map(|(s, n)| {
                        Ok((
                            u32::from(*s),
                            roundtable_core::spend_verification::frost::PublicNonce::from_bytes(*n)
                                .map_err(|_| Error::Crypto)?,
                        ))
                    })
                    .collect::<Result<Vec<_>, Error>>()?;
                Ok(Session::Frost(
                    roundtable_core::spend_verification::frost::Session::new(
                        p.threshold_info().clone(),
                        nonces,
                        p.signing_tweaks(i.keychain, i.index)
                            .map_err(|_| Error::Crypto)?,
                        i.message.to_vec(),
                    )
                    .map_err(|_| Error::Crypto)?,
                ))
            }
        }
    }

    fn fresh_proposer_nonce(
        &self,
        secret: Secret<'_>,
        seed: [u8; 32],
        input: u8,
        extra: Id,
    ) -> Result<Nonce, Error> {
        let i = self.inputs.get(usize::from(input)).ok_or(Error::Binding)?;
        match (&self.backend, secret) {
            (KeyPathPolicy::Musig2(p), Secret::Musig2(k)) => {
                let context = p
                    .signing_context(i.keychain, i.index)
                    .map_err(|_| Error::Crypto)?;
                let key: PublicKey = context.aggregated_pubkey();
                k.nonce(seed, &extra, Some((key, i.message)))
                    .map(Nonce::Musig2)
                    .map_err(|_| Error::Crypto)
            }
            (KeyPathPolicy::Frost(p), Secret::Frost(k)) => {
                if p.threshold_info()
                    .public_shares()
                    .get(usize::from(self.profile.proposer))
                    != Some(&k.public_share())
                {
                    return Err(Error::Binding);
                }
                let mut group = [2; 33];
                group[1..].copy_from_slice(
                    &p.output_key(i.keychain, i.index)
                        .map_err(|_| Error::Crypto)?
                        .serialize(),
                );
                k.nonce(seed, &extra, group, Some(i.message))
                    .map(Nonce::Frost)
                    .map_err(|_| Error::Crypto)
            }
            #[allow(unreachable_patterns)]
            _ => Err(Error::Binding),
        }
    }

    /// Validate and pin the public plan before any private proposer operation.
    pub(crate) fn prepare_proposal(
        &self,
        proposal: Proposal,
        offers: Vec<Offer>,
        layout: Vec<LayoutGroup>,
    ) -> Result<PreparedProposal, Error> {
        self.prepare_plan(
            proposal,
            offers
                .into_iter()
                .map(sign_protocol::ManifestOffer::Legacy)
                .collect(),
            layout,
        )
    }
    fn prepare_plan(
        &self,
        proposal: Proposal,
        offers: Vec<sign_protocol::ManifestOffer>,
        layout: Vec<LayoutGroup>,
    ) -> Result<PreparedProposal, Error> {
        self.proposal_matches(&proposal)?;
        signing_layout::claims_windows(
            &self.profile,
            &layout,
            &offers
                .iter()
                .map(|o| o.layout())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| Error::Binding)?,
        )
        .map_err(|_| Error::Binding)?;
        let scopes = signing_layout::scopes(&self.profile, &layout, offers.len())
            .map_err(|_| Error::Binding)?;
        for (offer, scope) in offers.iter().zip(&scopes) {
            if !offer.verify(scope) {
                return Err(Error::Proof);
            }
        }
        // Validate every used other-member pair before generating/signing any
        // proposer nonce. Duplicate indices and duplicate values are distinct checks.
        let mut named = BTreeSet::new();
        for group in &layout {
            let seats = (0..self.profile.owners.len() as u8)
                .filter(|s| *s != self.profile.proposer && group.mask & (1 << s) != 0)
                .collect::<Vec<_>>();
            for row in &group.inputs {
                for (seat, r) in seats.iter().zip(row) {
                    if !named.insert((
                        *seat,
                        offers[usize::from(r.offer)].nonces()[usize::from(r.index)],
                    )) {
                        return Err(Error::Proof);
                    }
                }
            }
        }
        let template = Manifest {
            proposal,
            offers,
            groups: layout
                .into_iter()
                .map(|group| Group {
                    mask: group.mask,
                    inputs: group
                        .inputs
                        .into_iter()
                        .map(|others| WireInput {
                            others,
                            proposer_nonce: [0; 66],
                            proposer_partial: [0; 32],
                        })
                        .collect(),
                })
                .collect(),
        };
        template.encode().map_err(|_| Error::Encoding)?;
        Ok(PreparedProposal {
            template,
            facts: self.facts,
            payment_facts: self.payment_facts,
            baseline: self.baseline,
            profile: self.profile.clone(),
        })
    }

    pub(crate) fn restore_proposal(&self, bytes: &[u8]) -> Result<PreparedProposal, Error> {
        let template = Manifest::decode(bytes).map_err(|_| Error::Encoding)?;
        if template
            .groups
            .iter()
            .flat_map(|g| &g.inputs)
            .any(|i| i.proposer_nonce != [0; 66] || i.proposer_partial != [0; 32])
        {
            return Err(Error::Binding);
        }
        let layout = template.layout();
        if template.version().map_err(|_| Error::Binding)? != 1 {
            return Err(Error::Binding);
        }
        self.prepare_plan(template.proposal, template.offers, layout)
    }

    #[cfg(test)]
    pub fn propose(
        &self,
        proposal: Proposal,
        offers: Vec<Offer>,
        layout: Vec<LayoutGroup>,
        secret: Secret<'_>,
        entropy: &mut impl Entropy,
    ) -> Result<Checked, Error> {
        self.produce(
            &self.prepare_proposal(proposal, offers, layout)?,
            secret,
            entropy,
        )
    }

    pub(crate) fn sign_proposal(
        &self,
        permit: &crate::table::fixed_proposing::Permit,
        secret: Secret<'_>,
        entropy: &mut impl Entropy,
    ) -> Result<Checked, Error> {
        self.produce(permit.plan(), secret, entropy)
    }

    fn produce(
        &self,
        prepared: &PreparedProposal,
        secret: Secret<'_>,
        entropy: &mut impl Entropy,
    ) -> Result<Checked, Error> {
        if prepared.facts != self.facts
            || prepared.baseline != self.baseline
            || prepared.profile != self.profile
        {
            return Err(Error::Binding);
        }
        #[cfg(any(test, feature = "test-support"))]
        let observed_plan = prepared.id()?;
        let proposal = prepared.template.proposal.clone();
        let offers = prepared.template.offers.clone();
        let layout = prepared.template.layout();
        let mut groups = Vec::new();
        for group in layout {
            let mut inputs = Vec::new();
            let seats = (0..self.profile.owners.len() as u8)
                .filter(|s| *s != self.profile.proposer && group.mask & (1 << s) != 0)
                .collect::<Vec<_>>();
            for (input_index, row) in group.inputs.into_iter().enumerate() {
                let mut intent = self.facts.to_vec();
                intent.extend(group.mask.to_be_bytes());
                intent.push(input_index as u8);
                let mut nonces = Vec::new();
                for (seat, r) in seats.iter().zip(&row) {
                    let offer = &offers[usize::from(r.offer)];
                    let public = offer.nonces()[usize::from(r.index)];
                    intent.push(*seat);
                    intent.extend(offer.window_commitment().map_err(|_| Error::Binding)?);
                    intent.push(r.index);
                    intent.extend(public);
                    nonces.push((*seat, public));
                }
                let extra = sign_protocol::digest(b"proposer-nonce", &intent);
                let mut seed = zeroize::Zeroizing::new([0; 32]);
                entropy.fill(seed.as_mut()).ok_or(Error::Entropy)?;
                let nonce = self.fresh_proposer_nonce(secret, *seed, input_index as u8, extra)?;
                let proposer_nonce = nonce.public();
                nonces.push((self.profile.proposer, proposer_nonce));
                nonces.sort_by_key(|(s, _)| *s);
                let session = self.session(group.mask, input_index as u8, &nonces)?;
                let proposer_partial = session.sign_observed(
                    self.profile.proposer,
                    nonce,
                    #[cfg(any(test, feature = "test-support"))]
                    Some(crate::table::cut::proposer::Component::new(
                        self.profile.proposer,
                        observed_plan,
                        group.mask,
                        input_index as u8,
                        proposer_nonce,
                    )),
                    #[cfg(any(test, feature = "test-support"))]
                    None,
                )?;
                inputs.push(WireInput {
                    others: row,
                    proposer_nonce,
                    proposer_partial,
                });
            }
            groups.push(Group {
                mask: group.mask,
                inputs,
            });
        }
        let signed = self.check_plan(
            Manifest {
                proposal,
                offers,
                groups,
            },
            self.profile.proposer,
        )?;
        #[cfg(any(test, feature = "test-support"))]
        crate::table::cut::proposer::bind(self.profile.proposer, observed_plan, signed.id());
        Ok(signed)
    }

    pub fn check(&self, manifest: Manifest, author: u8) -> Result<Checked, Error> {
        self.begin_check(manifest, author)?.finish()
    }

    /// Owned public work only. The receiver must revalidate current context
    /// before adopting a result; this frozen copy never extends freshness.
    pub fn begin_check(&self, manifest: Manifest, author: u8) -> Result<ManifestCheck, Error> {
        if manifest.version().map_err(|_| Error::Binding)? != 1 {
            return Err(Error::Binding);
        }
        Ok(ManifestCheck::new(self.clone(), manifest, author))
    }

    fn check_plan(&self, manifest: Manifest, author: u8) -> Result<Checked, Error> {
        ManifestCheck::new(self.clone(), manifest, author).finish()
    }
}

impl Checked {
    /// The same locally resolved proof context, even if another proposal
    /// displaced it from the member's public manifest cache between turns.
    pub(crate) fn same_public_context(&self, other: &Self) -> bool {
        self.id == other.id
            && self.profile == other.profile
            && self.facts == other.facts
            && self.payment_facts == other.payment_facts
            && self.baseline == other.baseline
            && self.canonical == other.canonical
    }

    pub fn baseline(&self) -> Id {
        self.baseline
    }
    pub fn review_commitment(&self) -> Id {
        sign_protocol::payment_review(self.payment_facts)
    }
    pub(crate) fn payment_facts(&self) -> Id {
        self.payment_facts
    }
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn id(&self) -> Id {
        self.id
    }
    pub fn facts(&self) -> Id {
        self.facts
    }
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn plan(&self, author: u8, groups: &[u32]) -> Result<sign_protocol::Plan, Error> {
        // check_plan computed this exact identity after validating the whole
        // manifest; neither it nor the public session can mutate afterward.
        // Keep the canonical claim and Plan checks, without re-encoding every
        // published nonce pair just to obtain the same object ID again.
        let claims = self
            .manifest
            .own_claims(author, groups)
            .map_err(|_| Error::Binding)?;
        let plan = sign_protocol::Plan {
            manifest: self.id,
            facts: self.facts,
            author,
            groups: groups.to_vec(),
            claims: claims.into_iter().collect(),
        };
        plan.id().map_err(|_| Error::Binding)?;
        Ok(plan)
    }

    /// The permit cannot be constructed or deserialized outside the durable
    /// signing boundary. All nonce receipts exist before any private signing.
    pub(crate) fn sign_claimed(
        &self,
        permit: &crate::table::fixed_signing::Permit,
        source: &Preprocessor<'_>,
    ) -> Result<VerifiedApproval, Error> {
        let plan = permit.plan();
        if self.plan(plan.author, &plan.groups)? != *plan || source.author != plan.author {
            return Err(Error::Binding);
        }
        let mut contributions = Vec::new();
        for mask in &plan.groups {
            let group = self
                .manifest
                .groups
                .iter()
                .find(|g| g.mask == *mask)
                .ok_or(Error::Binding)?;
            let position = (0..plan.author)
                .filter(|s| *s != self.profile.proposer && mask & (1 << s) != 0)
                .count();
            let mut partials = Vec::new();
            for (input_index, input) in group.inputs.iter().enumerate() {
                let reference = input.others.get(position).ok_or(Error::Binding)?;
                let offer = self
                    .manifest
                    .offers
                    .get(usize::from(reference.offer))
                    .ok_or(Error::Binding)?;
                let nonce = source.nonce(
                    offer.legacy_descriptor().map_err(|_| Error::Binding)?,
                    reference.index,
                )?;
                if nonce.public() != offer.nonces()[usize::from(reference.index)] {
                    return Err(Error::Binding);
                }
                partials.push(
                    self.sessions
                        .get(&(*mask, input_index as u8))
                        .ok_or(Error::Binding)?
                        .sign(plan.author, nonce)?,
                );
            }
            contributions.push(sign_protocol::Contribution {
                group: *mask,
                partials,
            });
        }
        self.verify_approval(
            Approval {
                manifest: self.id,
                author: plan.author,
                contributions,
            },
            plan.author,
        )
    }

    pub fn verify_approval(
        &self,
        approval: Approval,
        authenticated_author: u8,
    ) -> Result<VerifiedApproval, Error> {
        let mut work = ApprovalCheck::new(self, approval, authenticated_author)?;
        loop {
            if let std::task::Poll::Ready(proof) = work.step()? {
                return Ok(proof);
            }
        }
    }

    /// A cache hit only reuses the mathematics. The caller must authenticate
    /// the present object (or observe its protected release) on every use.
    pub(crate) fn cached_public_approval(
        &self,
        approval: &Approval,
        author: u8,
    ) -> Option<VerifiedApproval> {
        let proofs = self.observed_approvals.try_lock().ok()?;
        (proofs.get(&author) == Some(approval)).then(|| VerifiedApproval {
            approval: approval.clone(),
            facts: self.facts,
        })
    }

    pub(crate) fn remember_public_approval(&self, proof: &VerifiedApproval) {
        if proof.facts != self.facts || proof.approval.manifest != self.id {
            return;
        }
        if let Ok(mut proofs) = self.observed_approvals.try_lock() {
            proofs.insert(proof.approval.author, proof.approval.clone());
        }
    }

    pub(crate) fn verify_observed_approval(
        &self,
        approval: Approval,
        author: u8,
    ) -> Result<VerifiedApproval, Error> {
        if let Some(proof) = self.cached_public_approval(&approval, author) {
            return Ok(proof);
        }
        let verified = self.verify_approval(approval, author)?;
        self.remember_public_approval(&verified);
        Ok(verified)
    }

    /// Public aggregation does not require another approval or a live proposer.
    /// Each input may use any complete proposer group. Every returned signature
    /// has been verified by the scheme backend for its locally resolved context.
    #[cfg(test)]
    pub fn aggregate(
        &self,
        approvals: &[VerifiedApproval],
    ) -> Result<Option<Vec<[u8; 64]>>, Error> {
        let mut job = Aggregation::new(self, approvals)?;
        loop {
            if let std::task::Poll::Ready(result) = job.step()? {
                return Ok(result);
            }
        }
    }

    pub(crate) fn complete(
        &self,
        approvals: &[VerifiedApproval],
    ) -> Result<Option<VerifiedCompletion>, Error> {
        let mut job = Aggregation::new(self, approvals)?;
        loop {
            if let std::task::Poll::Ready(result) = job.step_completion()? {
                return Ok(result);
            }
        }
    }
}

impl VerifiedApproval {
    pub(crate) fn approval(&self) -> &Approval {
        &self.approval
    }
    pub(crate) fn facts(&self) -> Id {
        self.facts
    }
}

#[cfg(test)]
#[path = "signing_context_tests.rs"]
mod tests;

#[path = "tally_preprocessing.rs"]
mod tally_preprocessing;
pub(crate) use tally_preprocessing::VerifiedTallyComponent;

#[cfg(test)]
#[path = "private_entry_observer.rs"]
pub(crate) mod private_entry_observer;
