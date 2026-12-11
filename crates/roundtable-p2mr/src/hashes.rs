//! Tagged hashes, HMAC and HKDF (spec §0).

use bitcoin::hashes::{hmac, sha256, sha512, Hash, HashEngine};

/// `tagged(tag, x) = SHA256(SHA256(tag) ‖ SHA256(tag) ‖ x)`, as in BIP340. `parts` are
/// concatenated to form `x`.
pub fn tagged(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_byte_array());
    engine.input(tag_hash.as_byte_array());
    for part in parts {
        engine.input(part);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// HMAC-SHA512 (RFC 2104) over the concatenation of `parts`.
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut engine = hmac::HmacEngine::<sha512::Hash>::new(key);
    for part in parts {
        engine.input(part);
    }
    hmac::Hmac::<sha512::Hash>::from_engine(engine).to_byte_array()
}

/// HMAC-SHA256 (RFC 2104) over the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(key);
    for part in parts {
        engine.input(part);
    }
    hmac::Hmac::<sha256::Hash>::from_engine(engine).to_byte_array()
}

/// HKDF with SHA-256 (RFC 5869), producing 32 bytes. `info` parts are concatenated.
pub fn hkdf_sha256_32(salt: &[u8], ikm: &[u8], info: &[&[u8]]) -> [u8; 32] {
    let prk = hmac_sha256(salt, &[ikm]);
    let mut parts: Vec<&[u8]> = info.to_vec();
    parts.push(&[0x01]);
    hmac_sha256(&prk, &parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869, test case 1, first 32 bytes of the output.
    #[test]
    fn hkdf_rfc5869_case_1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        assert_eq!(
            hex::encode(hkdf_sha256_32(&salt, &ikm, &[&info])),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        );
    }

    /// BIP340's tagged hash of the empty string under "BIP0340/challenge" is a fixed value; this
    /// checks the construction against `bitcoin`'s own tagged hash.
    #[test]
    fn tagged_matches_bitcoin() {
        use bitcoin::taproot::TapLeafHash;
        let script = [0x51u8];
        let ours = tagged("TapLeaf", &[&[0xc0, 0x01], &script]);
        let theirs = TapLeafHash::from_script(
            bitcoin::Script::from_bytes(&script),
            bitcoin::taproot::LeafVersion::TapScript,
        );
        assert_eq!(ours, theirs.to_byte_array());
    }
}
