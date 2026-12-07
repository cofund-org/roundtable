//! Owned public wallet-opening parameters. Custody remains with the host; these
//! descriptors and their digest grant no authority to sign or replay commands.
use super::Encoder;

/// Existing native descriptor limit, also enforced before allocating a request.
pub const MAX_DESCRIPTOR_BYTES: usize = 128 * 1024;

/// Exact native wallet mechanism, independent of its resulting watch script.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Script multisig with local software signing.
    Script,
    /// MuSig2 watch wallet; signing stays with the protocol owner.
    Musig2,
    /// FROST watch wallet; signing stays with the protocol owner.
    Frost,
}

/// Invalid or oversized public opening parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidRequest;

/// Immutable public inputs paired with native owned opening material. Exact
/// network, wallet, member/history and lifecycle attempt belong in `OpenKey`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Request {
    kind: Kind,
    external: String,
    internal: String,
    digest: [u8; 32],
}
impl Request {
    /// Bound and copy the public descriptors.
    /// This does not parse/validate descriptors; the actual wallet adapter must.
    pub fn new(kind: Kind, external: &str, internal: &str) -> Result<Self, InvalidRequest> {
        if external.is_empty()
            || internal.is_empty()
            || external.len() > MAX_DESCRIPTOR_BYTES
            || internal.len() > MAX_DESCRIPTOR_BYTES
        {
            return Err(InvalidRequest);
        }
        let mut out = Encoder::new();
        out.bytes(b"Roundtable/WalletOpen/v1");
        out.byte(match kind {
            Kind::Script => 0,
            Kind::Musig2 => 1,
            Kind::Frost => 2,
        });
        out.bytes(external.as_bytes());
        out.bytes(internal.as_bytes());
        Ok(Self {
            kind,
            external: external.into(),
            internal: internal.into(),
            digest: out.finish(),
        })
    }
    /// Requested mechanism.
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// Exact external descriptor.
    pub fn external(&self) -> &str {
        &self.external
    }
    /// Exact internal descriptor.
    pub fn internal(&self) -> &str {
        &self.internal
    }
    /// Versioned public request commitment, not a durability receipt.
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}
