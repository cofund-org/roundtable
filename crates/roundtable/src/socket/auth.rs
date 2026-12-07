//! NIP-42 proofs for relays that request authentication.
//!
//! After formation the signer is the local participant's publishing identity.
//! AUTH is a relay connection requirement, not Roundtable membership or a
//! guarantee of private ciphertext reads. The common formation identity is
//! used only before the authenticated participant roster has been approved.

use super::event::{mint, MintError};
use super::seams::StreamSigner;
use crate::websocket::ConnectorEntropy;

/// NIP-42 authentication event kind.
pub const AUTH_KIND: u16 = 22_242;

/// Why an authentication event could not be built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    /// The relay URL or challenge carries a byte this layer will not encode.
    Unencodable,
    /// The signer would not sign.
    Unsigned,
}

/// One relay's outstanding challenge.
///
/// Taken rather than borrowed when answered, so a challenge cannot be replied
/// to twice. A second reply is not merely wasteful: relays scope authentication
/// to a connection, and answering a spent challenge is how a courier convinces
/// itself it is authenticated when the relay disagrees.
#[derive(Debug, Default)]
pub struct PendingChallenge(Option<String>);

impl PendingChallenge {
    /// Record a challenge the relay just sent, replacing any unanswered one.
    pub fn offered(&mut self, challenge: String) {
        self.0 = Some(challenge);
    }

    /// Take the outstanding challenge, if there is one.
    pub fn take(&mut self) -> Option<String> {
        self.0.take()
    }

    /// Whether a challenge is waiting to be answered.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.0.is_some()
    }
}

/// A signed authentication event, and the identifier the relay will echo.
#[derive(Debug)]
pub struct AuthEvent {
    /// The event's identifier, to match against the relay's acknowledgement.
    pub id: [u8; 32],
    /// The event object, ready to splice into an `AUTH` message.
    pub event: Vec<u8>,
}

/// A proof for one authorized challenge job. Repeated challenge text within
/// the same clock second must not reuse a prior job's acknowledgement ID.
pub fn build_auth_event_for_job(
    signer: &(impl StreamSigner + ?Sized),
    relay_url: &str,
    challenge: &str,
    now: u64,
    request: [u8; 16],
) -> Result<AuthEvent, AuthError> {
    if challenge.is_empty()
        || challenge.len() > super::grammar::MAX_CHALLENGE_BYTES
        || crate::websocket::RelayConnectTarget::parse(relay_url).is_err()
    {
        return Err(AuthError::Unencodable);
    }
    let tag = super::event::lower_hex(&request);
    let tags = serde_json::to_string(&[
        ["relay", relay_url],
        ["challenge", challenge],
        ["request", &tag],
    ])
    .map_err(|_| AuthError::Unencodable)?;
    let minted = mint(signer, AUTH_KIND, &tags, "", now).map_err(|error| match error {
        MintError::Unencodable => AuthError::Unencodable,
        MintError::Unsigned => AuthError::Unsigned,
    })?;
    Ok(AuthEvent {
        id: minted.id,
        event: minted.event,
    })
}
