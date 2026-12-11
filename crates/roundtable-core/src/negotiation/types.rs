use super::codec::{a, b, encode, ints, set, t, u, Value};
use super::{Error, Id};
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint, Xpub};
use bitcoin::secp256k1::{PublicKey, XOnlyPublicKey};
use std::collections::BTreeSet;

pub trait Cbor: Sized {
    fn value(&self) -> Value;
    fn parse(v: &Value) -> Result<Self, Error>;
}

/// A complete supported Bitcoin policy and key arrangement.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum Choice {
    /// Native P2WSH with HD keys at every seat.
    P2wshHd = 0,
    /// Research-preview MuSig2 with the cumulative Tally checkpoint gate.
    Musig2Tally = 7,
    /// Research-preview FROST with the cumulative Tally checkpoint gate.
    FrostTally = 8,
    /// Research-preview SHRINCS-only P2MR multisig, on Shrincsnet.
    P2mrShrincs = 9,
}
impl Choice {
    /// Whether this policy is n-of-n MuSig2 key-path.
    pub fn musig2(self) -> bool {
        matches!(self, Self::Musig2Tally)
    }
    /// Whether formation must generate a threshold key before policy approval.
    pub fn frost(self) -> bool {
        matches!(self, Self::FrostTally)
    }
    /// Whether the signed agreement requires Tally nonce preprocessing.
    pub fn tally(self) -> bool {
        matches!(self, Self::Musig2Tally | Self::FrostTally)
    }
    /// Whether this is the SHRINCS-only P2MR multisig.
    pub fn p2mr(self) -> bool {
        matches!(self, Self::P2mrShrincs)
    }
    /// The largest external recipient code this profile may agree. Code 5, a witness v2
    /// (P2MR) output, is open only to the Post-quantum profile; every other profile keeps
    /// refusing witness v2 recipients.
    pub fn max_recipient(self) -> u8 {
        if self.p2mr() {
            5
        } else {
            4
        }
    }
    pub fn parse(v: &Value) -> Result<Self, Error> {
        match v.uint(0, 9)? {
            0 => Ok(Self::P2wshHd),
            1 | 2 | 3 => Err(Error::Unsupported),
            5 | 6 => Err(Error::Unsupported),
            7 if cfg!(feature = "experimental-tally") => Ok(Self::Musig2Tally),
            8 if cfg!(all(
                feature = "experimental-tally",
                feature = "experimental-frost"
            )) =>
            {
                Ok(Self::FrostTally)
            }
            7 | 8 => Err(Error::Unsupported),
            9 if cfg!(feature = "experimental-p2mr") => Ok(Self::P2mrShrincs),
            9 => Err(Error::Unsupported),
            _ => Err(Error::Malformed),
        }
    }
}

/// Exact public signing material, independent of local custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KeyBinding {
    /// Final ChillDKG host/share binding, available only after key generation.
    Frost {
        /// Recoverable, separately derived ChillDKG host authority.
        host: PublicKey,
        /// Original full-parity threshold key, before address derivation.
        root: PublicKey,
        /// This seat's original full-parity public signing share.
        share: PublicKey,
    },
    /// A public account followed only by the fixed `/0/i` and `/1/i` suffixes.
    Hd {
        /// Exported public account, including its actual depth and chain code.
        xpub: Xpub,
        /// Claimed master fingerprint, locally checked against signing custody.
        fingerprint: Fingerprint,
        /// Complete account origin, at most sixteen children.
        origin: DerivationPath,
    },
    /// A P2MR seat's SHRINCS keys (`docs/p2mr-multisig-spec.md`): its static key for its
    /// device id, and its provably stateless identity key.
    P2mr {
        /// The rules version the table is bound to; 1 is the Shrincsnet node at `d8b78453`.
        rules_version: u8,
        /// The device id of the static key.
        device: [u8; 20],
        /// `0x01 ‖ SHRINCS public key`, with a real stateful root.
        static_key: [u8; 49],
        /// `0x01 ‖ SHRINCS public key`, with a zero stateful root.
        identity_key: [u8; 49],
    },
}

/// The P2MR rules versions this build implements.
pub const P2MR_RULES_VERSION: u8 = 1;

/// A recipient-code set bounded by the profile: exactly the old bound of 4 for every existing
/// profile, so their encodings and errors are unchanged, and 5 for the Post-quantum profile.
fn recipient_set(v: &Value, choice: Choice, nonempty: bool) -> Result<Vec<u8>, Error> {
    set(v, choice.max_recipient(), nonempty)
}

fn p2mr_key(v: &Value, identity: bool) -> Result<[u8; 49], Error> {
    let key = v.fixed::<49>()?;
    let stateless_only = key[33..].iter().all(|b| *b == 0);
    if key[0] != 0x01 || stateless_only != identity {
        return Err(Error::Malformed);
    }
    Ok(key)
}
impl KeyBinding {
    /// Derive exactly the requested branch/index, with no per-seat substitution.
    pub fn derive(&self, branch: u32, index: u32) -> Result<PublicKey, Error> {
        if branch > 1 || index >= (1 << 31) {
            return Err(Error::Malformed);
        }
        match self {
            Self::Frost { .. } | Self::P2mr { .. } => Err(Error::Unsupported),
            Self::Hd { xpub, .. } => xpub
                .derive_pub(
                    crate::crypto::verifier(),
                    &[
                        ChildNumber::from_normal_idx(branch).map_err(|_| Error::Malformed)?,
                        ChildNumber::from_normal_idx(index).map_err(|_| Error::Malformed)?,
                    ],
                )
                .map(|k| k.public_key)
                .map_err(|_| Error::Unsupported),
        }
    }
    pub fn check_network(&self, code: u8) -> Result<(), Error> {
        if let Self::Hd { xpub, .. } = self {
            if xpub.network
                != if code == 0 {
                    bitcoin::NetworkKind::Main
                } else {
                    bitcoin::NetworkKind::Test
                }
            {
                return Err(Error::Malformed);
            }
        }
        Ok(())
    }
}
impl Cbor for KeyBinding {
    fn value(&self) -> Value {
        match self {
            Self::Frost { host, root, share } => a([
                u(2u8),
                b(host.serialize()),
                b(root.serialize()),
                b(share.serialize()),
            ]),
            Self::Hd {
                xpub,
                fingerprint,
                origin,
            } => a([
                u(1u8),
                b(xpub.encode()),
                b(fingerprint.as_bytes()),
                a(origin.as_ref().iter().map(|c| u(u32::from(*c)))),
            ]),
            Self::P2mr {
                rules_version,
                device,
                static_key,
                identity_key,
            } => a([
                u(3u8),
                u(*rules_version),
                b(device),
                a([b(static_key), b(identity_key)]),
            ]),
        }
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let list = v.list(4)?;
        match list.first().ok_or(Error::Malformed)?.uint(0, 3)? {
            3 if cfg!(feature = "experimental-p2mr") => {
                let f = v.array(4)?;
                let rules_version = f[1].uint(1, 255)? as u8;
                if rules_version != P2MR_RULES_VERSION {
                    return Err(Error::Unsupported);
                }
                let keys = f[3].array(2)?;
                let static_key = p2mr_key(&keys[0], false)?;
                let identity_key = p2mr_key(&keys[1], true)?;
                Ok(Self::P2mr {
                    rules_version,
                    device: f[2].fixed()?,
                    static_key,
                    identity_key,
                })
            }
            3 => Err(Error::Unsupported),
            2 if cfg!(feature = "experimental-frost") => {
                let f = v.array(4)?;
                Ok(Self::Frost {
                    host: PublicKey::from_slice(f[1].bytes(33, 33)?)
                        .map_err(|_| Error::Malformed)?,
                    root: PublicKey::from_slice(f[2].bytes(33, 33)?)
                        .map_err(|_| Error::Malformed)?,
                    share: PublicKey::from_slice(f[3].bytes(33, 33)?)
                        .map_err(|_| Error::Malformed)?,
                })
            }
            0 => Err(Error::Unsupported),
            _ => {
                let f = v.array(4)?;
                let raw = f[1].fixed::<78>()?;
                if raw[..4] != [0x04, 0x88, 0xb2, 0x1e] && raw[..4] != [0x04, 0x35, 0x87, 0xcf] {
                    return Err(Error::Malformed);
                }
                let xpub = Xpub::decode(&raw).map_err(|_| Error::Malformed)?;
                let fingerprint = Fingerprint::from(f[2].fixed::<4>()?);
                let path = f[3]
                    .list(16)?
                    .iter()
                    .map(|n| {
                        n.uint(0, u32::MAX as u64)
                            .map(|n| ChildNumber::from(n as u32))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if path.len() != xpub.depth as usize {
                    return Err(Error::Malformed);
                }
                if let Some(last) = path.last() {
                    if *last != xpub.child_number {
                        return Err(Error::Malformed);
                    }
                } else if xpub.parent_fingerprint != Fingerprint::default()
                    || u32::from(xpub.child_number) != 0
                    || fingerprint != xpub.fingerprint()
                {
                    return Err(Error::Malformed);
                }
                Ok(Self::Hd {
                    xpub,
                    fingerprint,
                    origin: path.into(),
                })
            }
        }
    }
}

pub use crate::Chain;
impl Cbor for Chain {
    fn value(&self) -> Value {
        a([u(self.network), b(self.genesis), b(&self.signet_challenge)])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(3)?;
        let network = f[0].uint(0, 4)? as u8;
        let signet_challenge = f[2].bytes(0, 1000)?.to_vec();
        if (network == 2) == signet_challenge.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            network,
            genesis: f[1].fixed()?,
            signet_challenge,
        })
    }
}

/// Minimum required operation capacities, combined across every seat.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Minimums {
    /// Required input capacity, 1..512.
    pub inputs: u16,
    /// Required output capacity, 2..512.
    pub outputs: u16,
    /// Required canonical peer PSBT capacity, 1..16384 bytes.
    pub psbt_bytes: u32,
}
impl Default for Minimums {
    fn default() -> Self {
        Self {
            inputs: 1,
            outputs: 2,
            psbt_bytes: 1,
        }
    }
}
impl Cbor for Minimums {
    fn value(&self) -> Value {
        a([u(self.inputs), u(self.outputs), u(self.psbt_bytes)])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(3)?;
        Ok(Self {
            inputs: f[0].uint(1, 512)? as u16,
            outputs: f[1].uint(2, 512)? as u16,
            psbt_bytes: f[2].uint(1, 16384)? as u32,
        })
    }
}
/// A conservative envelope that the complete local integration can operate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum inputs, at most 512.
    pub inputs: u16,
    /// Maximum outputs, at most 512 and at least two.
    pub outputs: u16,
    /// Complete canonical peer PSBT limit, at most 16384 bytes.
    pub psbt_bytes: u32,
    /// Either descriptor branch including checksum, at most 8192 ASCII bytes.
    pub descriptor_bytes: u32,
}
impl Limits {
    /// Protocol hard ceilings; a signer must substantiate any advertised envelope.
    pub const CEILINGS: Self = Self {
        inputs: 512,
        outputs: 512,
        psbt_bytes: 16384,
        descriptor_bytes: 8192,
    };
}
impl Cbor for Limits {
    fn value(&self) -> Value {
        a([
            u(self.inputs),
            u(self.outputs),
            u(self.psbt_bytes),
            u(self.descriptor_bytes),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(4)?;
        Ok(Self {
            inputs: f[0].uint(1, 512)? as u16,
            outputs: f[1].uint(2, 512)? as u16,
            psbt_bytes: f[2].uint(1, 16384)? as u32,
            descriptor_bytes: f[3].uint(1, 8192)? as u32,
        })
    }
}

/// One component of a complete peer HD-origin pattern.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginComponent {
    /// Match precisely this uint32 child (high bit means hardened).
    Exact(u32),
    /// Match any unhardened child.
    Normal,
    /// Match any hardened child.
    Hardened,
    /// Match either kind of child.
    Any,
}
impl Cbor for OriginComponent {
    fn value(&self) -> Value {
        match self {
            Self::Exact(n) => a([u(0u8), u(*n)]),
            Self::Normal => a([u(1u8)]),
            Self::Hardened => a([u(2u8)]),
            Self::Any => a([u(3u8)]),
        }
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.list(2)?;
        match f.first().ok_or(Error::Malformed)?.uint(0, 3)? {
            0 => Ok(Self::Exact(v.array(2)?[1].uint(0, u32::MAX as u64)? as u32)),
            n => {
                v.array(1)?;
                Ok(match n {
                    1 => Self::Normal,
                    2 => Self::Hardened,
                    _ => Self::Any,
                })
            }
        }
    }
}
/// Constraints on each other HD participant's complete origin path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeerOrigins {
    /// Accept all structurally valid origins.
    Any,
    /// One to four complete patterns in canonical CBOR byte order.
    Patterns(Vec<Vec<OriginComponent>>),
}
impl PeerOrigins {
    /// Whether an origin matches at least one whole pattern.
    pub fn accepts(&self, path: &DerivationPath) -> bool {
        match self {
            Self::Any => true,
            Self::Patterns(patterns) => patterns.iter().any(|pattern| {
                pattern.len() == path.len()
                    && pattern.iter().zip(path.as_ref()).all(|(p, c)| {
                        let n = u32::from(*c);
                        match p {
                            OriginComponent::Exact(x) => *x == n,
                            OriginComponent::Normal => n < (1 << 31),
                            OriginComponent::Hardened => n >= (1 << 31),
                            OriginComponent::Any => true,
                        }
                    })
            }),
        }
    }
}
impl Cbor for PeerOrigins {
    fn value(&self) -> Value {
        match self {
            Self::Any => a([u(0u8)]),
            Self::Patterns(p) => a([u(1u8), a(p.iter().map(|p| a(p.iter().map(Cbor::value))))]),
        }
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        if *v == a([u(0u8)]) {
            return Ok(Self::Any);
        }
        let f = v.array(2)?;
        if f[0].uint(1, 1)? != 1 {
            return Err(Error::Malformed);
        }
        let ps = f[1].list(4)?;
        if ps.is_empty() {
            return Err(Error::Malformed);
        }
        let bytes = ps.iter().map(encode).collect::<Vec<_>>();
        if bytes.windows(2).any(|p| p[0] >= p[1]) {
            return Err(Error::Malformed);
        }
        Ok(Self::Patterns(
            ps.iter()
                .map(|p| p.list(16)?.iter().map(OriginComponent::parse).collect())
                .collect::<Result<_, Error>>()?,
        ))
    }
}

/// One seat’s account and operating limits for the requested wallet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyOption {
    /// Policy and key arrangement offered.
    pub choice: Choice,
    /// One preselected key for this choice.
    pub key: KeyBinding,
    /// Complete-origin acceptance for every other HD seat.
    pub peer_origins: PeerOrigins,
    /// Conservative complete-operation capacities.
    pub limits: Limits,
    /// Sorted external recipient codes: P2PKH, P2SH, P2WPKH, P2WSH, P2TR, and P2MR (5) for
    /// the Post-quantum profile only.
    pub recipients: Vec<u8>,
}
impl PolicyOption {
    pub fn check(&self, intent: &IntentCore) -> Result<(), Error> {
        self.key.check_network(intent.chain.network)?;
        if intent.choice != self.choice || self.choice.frost() {
            return Err(Error::Malformed);
        }
        if self.choice.p2mr() {
            if !matches!(self.key, KeyBinding::P2mr { .. }) {
                return Err(Error::Malformed);
            }
            // The Post-quantum type runs only on the exact chains whose rules it implements.
            if !matches!(
                crate::Network::from_negotiation_chain(&intent.chain),
                Some(crate::Network::Shrincsnet | crate::Network::Regtest)
            ) {
                return Err(Error::Unsupported);
            }
        } else if !matches!(self.key, KeyBinding::Hd { .. }) {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}
impl Cbor for PolicyOption {
    fn value(&self) -> Value {
        a([
            u(self.choice as u8),
            self.key.value(),
            self.peer_origins.value(),
            self.limits.value(),
            ints(&self.recipients),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(5)?;
        let choice = Choice::parse(&f[0])?;
        Ok(Self {
            choice,
            key: KeyBinding::parse(&f[1])?,
            peer_origins: PeerOrigins::parse(&f[2])?,
            limits: Limits::parse(&f[3])?,
            recipients: recipient_set(&f[4], choice, true)?,
        })
    }
}

fn valid_required_behaviors(values: &[u8]) -> bool {
    values == [0]
}

/// Founder-signed immutable requirements and bootstrap authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntentCore {
    /// Tagged commitment to the private shared formation secret.
    pub nonce: Id,
    /// Fresh opaque nonzero wallet identity.
    pub wallet: Id,
    /// Exact chain identity.
    pub chain: Chain,
    /// Authenticated table name.
    pub name: String,
    /// Exact ordered setup relay locators.
    pub formation_routes: Vec<String>,
    /// Exact ordered formed-wallet relay locators.
    pub wallet_routes: Vec<String>,
    /// Tagged commitment to the later table root.
    pub root_commitment: Id,
    /// Spending threshold; formation always needs every seat.
    pub threshold: u8,
    /// Total seat count, including founder.
    pub members: u8,
    /// Founder coordination authentication key.
    pub founder: Id,
    /// Invitation authorities in invitee seat order.
    pub invitations: Vec<Id>,
    /// Wallet profile chosen by the founder.
    pub choice: Choice,
    /// Exact required operating profile: `[0]`.
    pub behaviors: Vec<u8>,
    /// Required operation capacities.
    pub minimums: Minimums,
    /// Required external recipient classes in ascending order.
    pub required_recipients: Vec<u8>,
    /// Authenticated creation time used as the lower bound for relay history.
    pub table_created: u64,
}
pub(crate) fn valid_pub(p: Id) -> Result<(), Error> {
    XOnlyPublicKey::from_slice(&p)
        .map(|_| ())
        .map_err(|_| Error::Malformed)
}
fn routes(v: &Value) -> Result<Vec<String>, Error> {
    let out = v
        .list(8)?
        .iter()
        .map(|v| v.text(1, 256).map(str::to_owned))
        .collect::<Result<Vec<_>, _>>()?;
    if out.is_empty() || out.iter().collect::<BTreeSet<_>>().len() != out.len() {
        return Err(Error::Malformed);
    }
    for r in &out {
        let rest = r
            .strip_prefix("wss://")
            .or_else(|| r.strip_prefix("ws://"))
            .ok_or(Error::Malformed)?;
        let authority = rest.split(['/', '?']).next().ok_or(Error::Malformed)?;
        if authority.is_empty()
            || authority.contains('@')
            || !r.is_ascii()
            || r.bytes().any(|x| x <= 32 || x == 127 || x == b'#')
        {
            return Err(Error::Malformed);
        }
        // Use the same actual locator parser as transport before opening a route.
    }
    Ok(out)
}
impl Cbor for IntentCore {
    fn value(&self) -> Value {
        let mut values = vec![
            b(self.nonce),
            b(self.wallet),
            self.chain.value(),
            t(&self.name),
            a(self.formation_routes.iter().map(t)),
            a(self.wallet_routes.iter().map(t)),
            b(self.root_commitment),
            u(self.threshold),
            u(self.members),
            b(self.founder),
            a(self.invitations.iter().map(b)),
            a([u(self.choice as u8)]),
            ints(&self.behaviors),
            self.minimums.value(),
            ints(&self.required_recipients),
        ];
        values.push(u(self.table_created));
        a(values)
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(16)?;
        let table_created = f[15].uint(1, i64::MAX as u64)?;
        let members = f[8].uint(2, 20)? as u8;
        let founder = f[9].fixed()?;
        valid_pub(founder)?;
        let invitations = f[10]
            .array(members as usize - 1)?
            .iter()
            .map(Value::fixed)
            .collect::<Result<Vec<_>, _>>()?;
        let mut pubs = BTreeSet::from([founder]);
        for p in &invitations {
            valid_pub(*p)?;
            if !pubs.insert(*p) {
                return Err(Error::Malformed);
            }
        }
        let choice = Choice::parse(&f[11].array(1)?[0])?;
        let behaviors = set(&f[12], 0, true)?;
        if !valid_required_behaviors(&behaviors)
        {
            return Err(Error::Malformed);
        }
        let name = f[3].text(1, 64)?.to_owned();
        if name.starts_with(' ') || name.ends_with(' ') || name.bytes().any(|b| b < 32 || b == 127)
        {
            return Err(Error::Malformed);
        }
        let wallet = f[1].fixed()?;
        if wallet == [0; 32] {
            return Err(Error::Malformed);
        }
        Ok(Self {
            nonce: f[0].fixed()?,
            wallet,
            chain: Chain::parse(&f[2])?,
            name,
            formation_routes: routes(&f[4])?,
            wallet_routes: routes(&f[5])?,
            root_commitment: f[6].fixed()?,
            threshold: f[7].uint(1, members as u64)? as u8,
            members,
            founder,
            invitations,
            choice,
            behaviors,
            minimums: Minimums::parse(&f[13])?,
            required_recipients: recipient_set(&f[14], choice, false)?,
            table_created,
        })
    }
}

/// Compact public seat binding, retained separately from capability offers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimCore {
    /// Exact intent identity.
    pub setup: Id,
    /// Seat, founder at zero.
    pub seat: u8,
    /// Coordination authentication key.
    pub coordination: Id,
    /// Independently controlled wallet publisher key.
    pub publisher: Id,
}
impl Cbor for ClaimCore {
    fn value(&self) -> Value {
        a([
            b(self.setup),
            u(self.seat),
            b(self.coordination),
            b(self.publisher),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(4)?;
        let coordination = f[2].fixed()?;
        let publisher = f[3].fixed()?;
        valid_pub(coordination)?;
        valid_pub(publisher)?;
        if coordination == publisher {
            return Err(Error::Malformed);
        }
        Ok(Self {
            setup: f[0].fixed()?,
            seat: f[1].uint(0, 19)? as u8,
            coordination,
            publisher,
        })
    }
}

/// One authenticated immutable set of locally preselected policy choices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfferCore {
    /// Exact intent identity.
    pub setup: Id,
    /// Offering seat.
    pub seat: u8,
    /// Standalone claim identity.
    pub claim: Id,
    /// Supported required behavior codes: `[0]`.
    pub behaviors: Vec<u8>,
    /// This seat's required operation capacities.
    pub minimums: Minimums,
    /// This seat's required recipient types.
    pub required_recipients: Vec<u8>,
    /// This seat’s frozen offer for the requested wallet, if it can participate.
    pub option: Option<PolicyOption>,
}
impl Cbor for OfferCore {
    fn value(&self) -> Value {
        a([
            b(self.setup),
            u(self.seat),
            b(self.claim),
            ints(&self.behaviors),
            self.minimums.value(),
            ints(&self.required_recipients),
            a(self.option.iter().map(Cbor::value)),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        let f = v.array(7)?;
        let option = f[6].list(1)?.first().map(PolicyOption::parse).transpose()?;
        Ok(Self {
            setup: f[0].fixed()?,
            seat: f[1].uint(0, 19)? as u8,
            claim: f[2].fixed()?,
            behaviors: set(&f[3], 0, false)?,
            minimums: Minimums::parse(&f[4])?,
            required_recipients: recipient_set(
                &f[5],
                option.as_ref().map_or(Choice::P2wshHd, |o| o.choice),
                false,
            )?,
            option,
        })
    }
}

/// A single exact shared wallet configuration; offer history is not its identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Configuration {
    /// Exact intent identity.
    pub setup: Id,
    /// Selected complete policy choice.
    pub choice: Choice,
    /// Standalone claim cores and selected keys, in exact seat order.
    pub members: Vec<(ClaimCore, KeyBinding)>,
    /// Componentwise agreed operation envelope.
    pub limits: Limits,
    /// Complete common recipient intersection.
    pub recipients: Vec<u8>,
    /// Exact signed operating profile selected from the Intent and all offers.
    pub behaviors: Vec<u8>,
}
impl Configuration {
    pub fn check(&self, intent: &IntentCore, setup: Id) -> Result<(), Error> {
        if self.setup != setup
            || self.members.len() != intent.members as usize
            || intent.choice != self.choice
            || self.behaviors != intent.behaviors
        {
            return Err(Error::Unauthorized);
        }
        for (claim, key) in &self.members {
            key.check_network(intent.chain.network)?;
            if intent.invitations.contains(&claim.coordination)
                || intent.invitations.contains(&claim.publisher)
            {
                return Err(Error::Malformed);
            }
        }
        if self.members[0].0.coordination != intent.founder {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
impl Cbor for Configuration {
    fn value(&self) -> Value {
        a([
            b(self.setup),
            u(self.choice as u8),
            a(self.members.iter().map(|(c, k)| a([c.value(), k.value()]))),
            self.limits.value(),
            ints(&self.recipients),
            ints(&self.behaviors),
        ])
    }
    fn parse(v: &Value) -> Result<Self, Error> {
        if encode(v).len() > 12288 {
            return Err(Error::Bounds);
        }
        let f = v.array(6)?;
        let setup = f[0].fixed()?;
        let choice = Choice::parse(&f[1])?;
        let ms = f[2].list(20)?;
        if ms.len() < 2 {
            return Err(Error::Malformed);
        }
        let mut members = Vec::new();
        let mut authorities = BTreeSet::new();
        for (seat, m) in ms.iter().enumerate() {
            let f = m.array(2)?;
            let claim = ClaimCore::parse(&f[0])?;
            if claim.setup != setup
                || claim.seat as usize != seat
                || !authorities.insert(claim.coordination)
                || !authorities.insert(claim.publisher)
            {
                return Err(Error::Malformed);
            }
            members.push((claim, KeyBinding::parse(&f[1])?));
        }
        let behaviors = set(&f[5], 0, true)?;
        if !valid_required_behaviors(&behaviors)
            || members
                .iter()
                .any(|(_, key)| {
                    choice.frost() != matches!(key, KeyBinding::Frost { .. })
                        || choice.p2mr() != matches!(key, KeyBinding::P2mr { .. })
                })
        {
            return Err(Error::Malformed);
        }
        Ok(Self {
            setup,
            choice,
            members,
            limits: Limits::parse(&f[3])?,
            recipients: recipient_set(&f[4], choice, true)?,
            behaviors,
        })
    }
}
