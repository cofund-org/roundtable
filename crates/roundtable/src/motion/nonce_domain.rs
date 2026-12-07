//! Private nonce-domain derivation and sealed representation, without persistence.
//! Neither loading nor deriving material grants permission to sign.
use crate::{
    crypto::nip44::{self, ConversationKey},
    motion::{
        tally_codec::{tagged, Error, Id},
        tally_nonce::Header,
        tally_policy::Policy,
    },
    socket::seams::Entropy,
};
use bitcoin::{
    hashes::{hmac, sha256, Hash, HashEngine},
    secp256k1::SecretKey,
};
use zeroize::Zeroizing;

const SEALED_PLAINTEXT: usize = 1 + 32 + 32 + 32;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Scope {
    pub network: Id,
    pub wallet: Id,
    pub configuration: Id,
    pub owner: Id,
    pub history: Id,
}
impl Scope {
    pub(crate) fn from_policy(policy: &Policy, owner: u8) -> Result<Self, Error> {
        policy.validate()?;
        let (seal, _) = policy.roster.get(owner as usize).ok_or(Error::Binding)?;
        Ok(Self {
            network: policy.network,
            wallet: policy.wallet,
            configuration: policy.configuration,
            owner: *seal,
            history: policy.history,
        })
    }
    pub(crate) fn id(&self) -> Id {
        let mut bytes = Vec::with_capacity(160);
        for id in [
            self.network,
            self.wallet,
            self.configuration,
            self.owner,
            self.history,
        ] {
            bytes.extend(id);
        }
        tagged(b"Roundtable/Tally/nonce-domain-scope", &bytes)
    }
    fn check_owner(&self, owner: &SecretKey) -> Result<(), Error> {
        if owner
            .x_only_public_key(&bitcoin::secp256k1::Secp256k1::new())
            .0
            .serialize()
            != self.owner
            || [self.network, self.wallet, self.configuration, self.history].contains(&[0; 32])
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
}

pub(crate) struct Secret(Zeroizing<[u8; 32]>);
impl core::fmt::Debug for Secret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NonceDomain(<redacted>)")
    }
}
fn mac(key: &[u8], input: &[u8]) -> [u8; 32] {
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(key);
    engine.input(input);
    hmac::Hmac::from_engine(engine).to_byte_array()
}
impl Secret {
    pub(crate) fn fresh(entropy: &mut impl Entropy) -> Result<Self, Error> {
        let mut key = Zeroizing::new([0; 32]);
        entropy.fill(key.as_mut()).ok_or(Error::Entropy)?;
        if *key == [0; 32] {
            return Err(Error::Entropy);
        }
        Ok(Self(key))
    }
    pub(crate) fn id(&self) -> Id {
        tagged(b"Roundtable/Tally/v2/domain", self.0.as_ref())
    }
    fn validate(
        &self,
        owner: &SecretKey,
        header: &Header,
        policy: &Policy,
        index: u8,
    ) -> Result<(), Error> {
        header.validate_for(policy)?;
        if header.domain != self.id() || index >= header.count {
            return Err(Error::Binding);
        }
        Scope::from_policy(policy, header.owner)?.check_owner(owner)
    }
    /// Exact reference KDF. The backend receives this seed only through the
    /// later one-use gate; this derivation itself does not consume a nonce.
    pub(crate) fn nonce_seed(
        &self,
        owner: &SecretKey,
        header: &Header,
        policy: &Policy,
        index: u8,
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.validate(owner, header, policy, index)?;
        self.derive(
            owner,
            header,
            index,
            b"Roundtable/Tally/v2/nonce-key\0",
            b"Roundtable/Tally/v2/nonce-seed\0",
        )
    }
    pub(crate) fn resource_tag(
        &self,
        owner: &SecretKey,
        header: &Header,
        policy: &Policy,
        index: u8,
    ) -> Result<Id, Error> {
        self.validate(owner, header, policy, index)?;
        Ok(*self.derive(
            owner,
            header,
            index,
            b"Roundtable/Tally/v2/tag-key\0",
            b"Roundtable/Tally/v2/resource\0",
        )?)
    }
    fn derive(
        &self,
        owner: &SecretKey,
        header: &Header,
        index: u8,
        key_label: &[u8],
        output_label: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, Error> {
        let root = Zeroizing::new(owner.secret_bytes());
        let mut key_input = Zeroizing::new(key_label.to_vec());
        key_input.extend_from_slice(self.0.as_ref());
        let key = Zeroizing::new(mac(root.as_ref(), &key_input));
        let mut input = output_label.to_vec();
        input.extend(header.id()?);
        input.extend(u32::from(index).to_be_bytes());
        Ok(Zeroizing::new(mac(key.as_ref(), &input)))
    }
    fn vault(
        scope: &Scope,
        local_history: Id,
        owner: &SecretKey,
    ) -> Result<Zeroizing<ConversationKey>, Error> {
        scope.check_owner(owner)?;
        if local_history == [0; 32] {
            return Err(Error::Binding);
        }
        let root = Zeroizing::new(owner.secret_bytes());
        let mut input = b"Roundtable/Tally/nonce-domain-vault\0".to_vec();
        input.extend(local_history);
        input.extend(scope.id());
        Ok(Zeroizing::new(ConversationKey::from_bytes(mac(
            root.as_ref(),
            &input,
        ))))
    }
    pub(crate) fn seal(
        &self,
        scope: &Scope,
        local_history: Id,
        owner: &SecretKey,
        entropy: &mut impl Entropy,
    ) -> Result<Vec<u8>, Error> {
        let key = Self::vault(scope, local_history, owner)?;
        let mut plaintext = Zeroizing::new(vec![1]);
        plaintext.extend(scope.id());
        plaintext.extend(self.id());
        plaintext.extend_from_slice(self.0.as_ref());
        let mut nonce = [0; 32];
        entropy.fill(&mut nonce).ok_or(Error::Entropy)?;
        nip44::encrypt(&key, &plaintext, &nonce).map_err(|_| Error::Proof)
    }
    pub(crate) fn open(
        bytes: &[u8],
        scope: &Scope,
        local_history: Id,
        owner: &SecretKey,
        expected: Id,
    ) -> Result<Self, Error> {
        let key = Self::vault(scope, local_history, owner)?;
        let plaintext = Zeroizing::new(nip44::decrypt(&key, bytes).map_err(|_| Error::Proof)?);
        if plaintext.len() != SEALED_PLAINTEXT
            || plaintext[0] != 1
            || plaintext[1..33] != scope.id()
            || plaintext[33..65] != expected
        {
            return Err(Error::Binding);
        }
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&plaintext[65..]);
        let result = Self(secret);
        if *result.0 == [0; 32] || result.id() != expected {
            return Err(Error::Binding);
        }
        Ok(result)
    }
    #[cfg(test)]
    pub(crate) fn fixture(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}
