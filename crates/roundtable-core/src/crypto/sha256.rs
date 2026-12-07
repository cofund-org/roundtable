//! The existing pinned SHA-256 implementation, without host effects or a
//! concatenation allocation. Callers own input bounds and domain separation.

/// Hash the exact concatenation of these byte slices. Chunk boundaries do not
/// change the digest. Native CPU acceleration and portable targets use the
/// same algorithm; this does not grant authority to the bytes being hashed.
#[must_use]
pub fn hash_chunks<const N: usize>(chunks: [&[u8]; N]) -> [u8; 32] {
    bitcoin_hashes::sha256::Hash::hash_byte_chunks(chunks).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::{sha256, Hash, HashEngine};

    #[test]
    fn chunks_preserve_sha256_vectors_and_existing_cache_keys() {
        assert_eq!(
            hash_chunks([b"a".as_slice(), b"", b"bc"]),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ],
        );
        assert_eq!(hash_chunks([]), sha256::Hash::hash(&[]).to_byte_array());
        let stream = [2; 32];
        let wallet = [5; 32];
        for size in [
            0,
            1,
            31,
            32,
            55,
            56,
            63,
            64,
            65,
            127,
            128,
            129,
            4096,
            crate::limits::MAX_EVENT_BYTES,
        ] {
            let seal: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut old = sha256::Hash::engine();
            old.input(&stream);
            old.input(&wallet);
            old.input(&seal);
            let expected = sha256::Hash::from_engine(old).to_byte_array();
            assert_eq!(hash_chunks([stream.as_slice(), &wallet, &seal]), expected);
            let split = size / 2;
            assert_eq!(
                hash_chunks([stream.as_slice(), &wallet, &seal[..split], &seal[split..]]),
                expected
            );
            assert_ne!(hash_chunks([[3; 32].as_slice(), &wallet, &seal]), expected);
            assert_ne!(hash_chunks([stream.as_slice(), &[6; 32], &seal]), expected);
        }
    }
}
