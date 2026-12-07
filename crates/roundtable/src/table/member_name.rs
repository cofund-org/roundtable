//! Optional initial display names, independently authenticated from enrollment.
//!
//! These statements never grant a seat or contribute to a formation draft.
use super::invitation::Context;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};

/// Maximum UTF-8 bytes in a table or member display name.
pub const MAX_NAME_BYTES: usize = 64;

/// An invalid display string, encoding, or signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemberNameError;

/// Validate display text without changing its signed bytes.
pub fn validate_member_name(name: &str) -> Result<(), MemberNameError> {
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || name.trim() != name
        || name.chars().any(|c| {
            c.is_control()
                || matches!(c,
            '\u{2028}' | '\u{2029}' | '\u{061c}' | '\u{200e}' | '\u{200f}' |
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(MemberNameError);
    }
    Ok(())
}

/// One seat's self-description, bound to its accepted seal key and context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InitialMemberName {
    slot: u8,
    name: String,
    signature: [u8; 64],
}

impl InitialMemberName {
    /// Sign an initial choice. Callers persist it before minting its first carrier.
    pub fn sign(
        context: &Context,
        slot: u8,
        name: &str,
        secret: &SecretKey,
    ) -> Result<Self, MemberNameError> {
        validate_member_name(name)?;
        if u16::from(slot) >= context.members {
            return Err(MemberNameError);
        }
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, secret);
        let public = keypair.x_only_public_key().0;
        let signature = secp
            .sign_schnorr_no_aux_rand(
                &Message::from_digest(Self::digest(context, slot, name, public)),
                &keypair,
            )
            .serialize();
        Ok(Self {
            slot,
            name: name.to_owned(),
            signature,
        })
    }

    fn digest(context: &Context, slot: u8, name: &str, public: XOnlyPublicKey) -> [u8; 32] {
        let mut bytes = context.commitment().to_vec();
        bytes.push(slot);
        bytes.extend_from_slice(&public.serialize());
        bytes.push(name.len() as u8);
        bytes.extend_from_slice(name.as_bytes());
        super::invitation::tagged(b"MDK/RoundtableInitialMemberName/v1", &bytes)
    }

    /// Canonical wire encoding; signatures do not determine semantic identity.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![self.slot, self.name.len() as u8];
        bytes.extend_from_slice(self.name.as_bytes());
        bytes.extend_from_slice(&self.signature);
        bytes
    }
    /// Original zero-based seat.
    pub fn slot(&self) -> u8 {
        self.slot
    }
    /// Exact authenticated UTF-8 name.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Verified display facts in original seat order, including partial formation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberNameSnapshot {
    /// Zero-based original seat.
    pub slot: u8,
    /// Established coordination identity; founder identity is known from context.
    pub seal_public: Option<XOnlyPublicKey>,
    /// Independently verified publisher identity once its claim is accepted.
    pub publisher_public: Option<XOnlyPublicKey>,
    /// A verified enrollment claim for this seat has been retained.
    pub claimed: bool,
    /// Self-chosen display name, absent for unknown or conflicting evidence.
    pub name: Option<String>,
    /// Two valid distinct names were observed for the same established key.
    pub name_conflict: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equivalent_signatures_verify_the_same_local_name() {
        let secret = SecretKey::from_slice(&[3; 32]).unwrap();
        let secp = Secp256k1::new();
        let keypair = Keypair::from_secret_key(&secp, &secret);
        let public = keypair.x_only_public_key().0;
        let context = Context {
            session_id: [1; 32],
            wallet_id: [2; 32],
            network: bitcoin::Network::Regtest.into(),
            members: 2,
            threshold: 2,
            table_created: 123,
            stream_commitment: [4; 32],
            founder: public,
            formation_relay_list_hash: [5; 32],
            wallet_relay_list_hash: [6; 32],
            name_hash: [7; 32],
        };
        let first = InitialMemberName::sign(&context, 0, "Alice", &secret).unwrap();
        let mut second = first.clone();
        second.signature = secp
            .sign_schnorr_with_aux_rand(
                &Message::from_digest(InitialMemberName::digest(&context, 0, "Alice", public)),
                &keypair,
                &[9; 32],
            )
            .serialize();
        assert_ne!(first.signature, second.signature);
        let message = Message::from_digest(InitialMemberName::digest(&context, 0, "Alice", public));
        let other_seat =
            Message::from_digest(InitialMemberName::digest(&context, 1, "Alice", public));
        for record in [first, second] {
            let encoded = record.encode();
            assert_eq!(&encoded[..7], b"\x00\x05Alice");
            let sig = bitcoin::secp256k1::schnorr::Signature::from_slice(&encoded[7..]).unwrap();
            secp.verify_schnorr(&sig, &message, &public).unwrap();
            assert!(secp.verify_schnorr(&sig, &other_seat, &public).is_err());
        }
    }

    #[test]
    fn text_vectors() {
        for name in ["José", "O'Connor", "東京", "علي", "🙂", &"é".repeat(32)] {
            assert!(validate_member_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            " Alice",
            "Alice\u{a0}",
            "a\n",
            "a\u{85}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{061c}",
            "a\u{200e}",
            "a\u{202e}",
            "a\u{2069}",
            &"é".repeat(33),
        ] {
            assert!(validate_member_name(name).is_err(), "{name}");
        }
        for c in [
            '\u{0009}', '\u{000a}', '\u{000b}', '\u{000c}', '\u{000d}', '\u{0020}', '\u{0085}',
            '\u{00a0}', '\u{1680}', '\u{2000}', '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}',
            '\u{2005}', '\u{2006}', '\u{2007}', '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}',
            '\u{2029}', '\u{202f}', '\u{205f}', '\u{3000}',
        ] {
            assert!(validate_member_name(&format!("{c}Alice")).is_err());
            assert!(validate_member_name(&format!("Alice{c}")).is_err());
        }
        for c in [
            '\u{061c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
            '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ] {
            assert!(validate_member_name(&format!("A{c}B")).is_err());
        }
    }
}
