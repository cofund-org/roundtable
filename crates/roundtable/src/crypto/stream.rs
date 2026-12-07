//! Stable stream encryption and independently owned publishing identities.
//!
//! # Two planes, one derivation
//!
//! A table runs two streams. The **table** plane is keyed by `table_root` and
//! carries spends; the **formation** plane is keyed by the founder-signed
//! session identifier and carries the three formation waves.
//!
//! They are separate for a reason that is easy to lose. Formation must be
//! keyed by something *identical on every branch an equivocating founder could
//! mint*, and the session identifier is founder-signed, so it is. `table_root`
//! is not: a founder running two tables has two roots, and formation keyed on
//! one would put each victim on a stream the other cannot see — which is
//! exactly the split a shared formation stream exists to make visible.
//!
//! No stream is keyed by a seat scalar. Seats are one-use bearer capabilities;
//! disclosing them for common discovery would destroy their enrollment role.
//! Table publication instead uses each participant's personal `PublisherKey`,
//! whose public identity is committed during formation. Public relays may
//! disclose ciphertext; only possession of the stable encryption root opens it.
//!
//! # The commitment
//!
//! An invitation carries a *commitment* to the table's stream key, never the
//! key. The commitment lets an invitee check that the
//! `table_root` it is later given is the one the founder signed up to, without
//! the file itself being a read capability.

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};

use super::hkdf;
use super::nip44::ConversationKey;
use crate::socket::seams::StreamSigner;
use crate::TableStream;

/// Which stream a key belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plane {
    /// Spends, keyed by `table_root`.
    Table,
    /// The formation waves, keyed by the session identifier.
    Formation,
}

impl Plane {
    /// The domain label mixed into this plane's derivation.
    ///
    /// Distinct labels are what stop one plane's key being the other's: they
    /// share a wallet identifier and an epoch, so the label is the only thing
    /// separating them.
    /// How this plane names its cursor row.
    ///
    /// The cursor is keyed by plane, so the key has to come from the plane
    /// rather than from a string a caller passes alongside it — two callers
    /// spelling it differently would keep two cursors for one plane, and the
    /// one that committed last would look like the only one.
    #[must_use]
    pub const fn cursor_key(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Formation => "formation",
        }
    }

    /// Whether this plane carries spends.
    ///
    /// Formation carries seats, rosters and approvals, and finishes before any
    /// spend exists. A proposal arriving on it is not an early spend to store:
    /// it is a message on the wrong stream, and storing it would fix a header
    /// for a table that does not have a roster yet.
    #[must_use]
    pub const fn carries_proposals(self) -> bool {
        matches!(self, Self::Table)
    }

    const fn label(self) -> &'static [u8] {
        match self {
            Self::Table => b"MDK/TableStream/v1",
            Self::Formation => b"MDK/FormationStream/v1",
        }
    }
}

/// The epoch a derivation is pinned at.
///
/// Carried in the derivation and in the binding tag so rotation is expressible,
/// and pinned at zero because rotating a stream key needs per-epoch sockets
/// that do not exist. A field that is carried but never varied is cheap; one
/// that has to be retrofitted later is not.
pub const EPOCH: u32 = 0;

/// Why a stream key could not be derived.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamError {
    /// The derivation did not reach a usable key.
    ///
    /// Unreachable in practice — each attempt fails with probability about
    /// 2^-128 — but returned rather than panicked, because a wallet that
    /// cannot derive its own stream should refuse to run, not abort.
    Underivable,
}

/// A participant's independently owned publishing identity for one table.
///
/// This is derived from personal custody, never from the shared encryption
/// root. The session and wallet binding prevent publisher linkage across
/// tables, while deterministic derivation permits an independent reopening.
pub struct PublisherKey {
    keypair: Keypair,
}

impl PublisherKey {
    pub(crate) fn from_secret(secret: SecretKey) -> Self {
        Self {
            keypair: Keypair::from_secret_key(&Secp256k1::new(), &secret),
        }
    }
    /// Derive the publisher under a domain distinct from seals and encryption.
    pub fn derive(
        personal_secret: &SecretKey,
        session_id: &[u8; 32],
        wallet_id: &[u8; 32],
    ) -> Result<Self, StreamError> {
        const LABEL: &[u8] = b"MDK/RoundtablePublisher/v1";
        let prk = hkdf::extract(LABEL, &personal_secret.secret_bytes());
        for counter in 0..=u8::MAX {
            let mut info = Vec::with_capacity(LABEL.len() + 66);
            info.extend_from_slice(LABEL);
            info.push(0);
            info.extend_from_slice(session_id);
            info.extend_from_slice(wallet_id);
            info.push(counter);
            let mut seed = [0; 32];
            hkdf::expand(&prk, &info, &mut seed);
            let Ok(secret) = SecretKey::from_slice(&seed) else {
                continue;
            };
            return Ok(Self {
                keypair: Keypair::from_secret_key(&Secp256k1::new(), &secret),
            });
        }
        Err(StreamError::Underivable)
    }

    /// The public author committed by every participant during formation.
    #[must_use]
    pub fn public(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }
}

impl StreamSigner for PublisherKey {
    fn public(&self) -> XOnlyPublicKey {
        self.public()
    }

    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.keypair)
                .serialize(),
        )
    }
}

impl core::fmt::Debug for PublisherKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PublisherKey")
    }
}

/// One plane's stable encryption key and formation's common outer signer.
/// Table-plane outer signatures use [`PublisherKey`] instead.
#[derive(Clone)]
pub struct StreamKey {
    keypair: Keypair,
    conversation: ConversationKey,
    plane: Plane,
}

impl StreamKey {
    /// Derive a plane's key from its root.
    ///
    /// `root` is `table_root` for the table plane and the session identifier
    /// for formation. `wallet_id` binds the derivation to one wallet so two
    /// wallets sharing a root — which formation briefly does — do not share a
    /// stream.
    ///
    /// # Errors
    ///
    /// [`StreamError::Underivable`] if no counter reaches a valid scalar.
    pub fn derive(
        plane: Plane,
        root: &[u8; 32],
        wallet_id: &[u8; 32],
    ) -> Result<Self, StreamError> {
        let secp = Secp256k1::new();
        let prk = hkdf::extract(plane.label(), root);

        // The counter byte is the retry. HKDF output is uniform over 32 bytes
        // and a secp256k1 scalar is not quite every 32-byte string, so a
        // derivation that could not retry would have a small chance of simply
        // having no key -- and a wallet whose table happened to land there
        // would be unopenable with no recourse.
        for counter in 0..=u8::MAX {
            let mut info = Vec::with_capacity(plane.label().len() + 1 + 32 + 4 + 1);
            info.extend_from_slice(plane.label());
            info.push(0x00);
            info.extend_from_slice(wallet_id);
            info.extend_from_slice(&EPOCH.to_be_bytes());
            info.push(counter);

            let mut seed = [0_u8; 32];
            hkdf::expand(&prk, &info, &mut seed);
            let Ok(secret) = SecretKey::from_slice(&seed) else {
                continue;
            };
            let conversation =
                ConversationKey::of_stream(&secret).map_err(|_| StreamError::Underivable)?;
            return Ok(Self {
                keypair: Keypair::from_secret_key(&secp, &secret),
                conversation,
                plane,
            });
        }
        Err(StreamError::Underivable)
    }

    /// The public derivation used by encryption commitments and bootstrap.
    #[must_use]
    pub fn public(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }

    /// Common-author addressing for the formation bootstrap.
    /// Formed members instead construct `TableStream::participants` from their
    /// unanimously authenticated publisher roster.
    #[must_use]
    pub fn addressing(&self) -> TableStream {
        TableStream::new(self.public())
    }

    /// The key both envelope layers encrypt under.
    #[must_use]
    pub fn conversation(&self) -> &ConversationKey {
        &self.conversation
    }

    /// Which plane this is.
    #[must_use]
    pub fn plane(&self) -> Plane {
        self.plane
    }

    /// The commitment an invitation carries instead of the key itself.
    ///
    /// Tagged so it cannot be confused with any other digest over the same
    /// bytes, and over the public key rather than the root, so checking it
    /// requires deriving the key — which is exactly the step an invitee must
    /// take before trusting a `table_root` it was handed.
    #[must_use]
    pub fn commitment(&self) -> [u8; 32] {
        commitment_to(&self.public())
    }
}

/// The commitment an invitation carries for a table-stream public key.
#[must_use]
pub fn commitment_to(public: &XOnlyPublicKey) -> [u8; 32] {
    let mut engine = sha256::Hash::engine();
    bitcoin::hashes::HashEngine::input(&mut engine, b"MDK/StreamCommitment/v1");
    bitcoin::hashes::HashEngine::input(&mut engine, &public.serialize());
    sha256::Hash::from_engine(engine).to_byte_array()
}

impl StreamSigner for StreamKey {
    fn public(&self) -> XOnlyPublicKey {
        self.keypair.x_only_public_key().0
    }

    fn sign(&self, digest: &[u8; 32]) -> Option<[u8; 64]> {
        // No auxiliary randomness: an authentication event or a wrap rebuilt
        // after a restart must sign to the same bytes, or its identifier
        // changes and the relay stores a second copy of something this device
        // already believes is there.
        Some(
            Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &self.keypair)
                .serialize(),
        )
    }
}

impl core::fmt::Debug for StreamKey {
    /// Names the plane and nothing else.
    ///
    /// The public key is the table's address on a relay, so it is not innocuous
    /// even though it is public: printing it in a log links this device to that
    /// table for anyone who reads the log.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "StreamKey({:?})", self.plane)
    }
}
