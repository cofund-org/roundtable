use roundtable_shrincs::cache::TreeCache;
use roundtable_shrincs::{
    is_stateless_only, keygen, keygen_stateless_only, keygen_with_cache, keygen_with_limit, sign,
    sign_with_cache, signature_kind, verify, Error, PublicKey, SignatureKind, Structure,
    STATELESS_SIGNATURE_SIZE,
};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn seed(tag: &str) -> [u8; 48] {
    use hashes::{sha256, Hash};
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(sha256::Hash::hash(format!("{tag}1").as_bytes()).as_byte_array());
    out[32..]
        .copy_from_slice(&sha256::Hash::hash(format!("{tag}2").as_bytes()).as_byte_array()[..16]);
    out
}

/// Every verification vector of the Shrincsnet node gives the node's answer.
#[test]
fn node_vectors() {
    let data = include_str!("data/node_shrincs_vectors.json");
    let vectors: Vec<serde_json::Value> = serde_json::from_str(data).unwrap();
    assert_eq!(vectors.len(), 41);
    for v in vectors {
        let pk = PublicKey::from_slice(&unhex(v["pubkey"].as_str().unwrap())).unwrap();
        let msg = unhex(v["msg"].as_str().unwrap());
        let ctx = unhex(v["ctx"].as_str().unwrap());
        let sig = unhex(v["sig"].as_str().unwrap());
        let valid = v["valid"].as_bool().unwrap();
        assert_eq!(verify(&msg, &sig, &ctx, &pk), valid, "{}", v["comment"]);
    }
}

/// `test_vectors/keygen.csv.fp` of the SHRINCS draft the node pins (`b9464f9`), reproduced from
/// the inputs of its `gen_test_vectors.py`.
#[test]
fn keygen_matches_reference_fingerprint() {
    use hashes::{sha256, Hash};
    let inputs = [
        ("bxmss-5", Structure::balanced(5).unwrap()),
        ("bxmss-8", Structure::balanced(8).unwrap()),
        ("uxmss-5", Structure::unbalanced(5)),
        ("uxmss-6", Structure::unbalanced(6)),
        ("uxmss-8", Structure::unbalanced(8)),
        ("uxmss-255", Structure::unbalanced(255)),
    ];
    let mut csv = String::from("seed,structure,seckey,pubkey\r\n");
    for (tag, structure) in inputs {
        let mut derived = Vec::new();
        derived.extend_from_slice(sha256::Hash::hash(format!("{tag}1").as_bytes()).as_byte_array());
        derived.extend_from_slice(sha256::Hash::hash(format!("{tag}2").as_bytes()).as_byte_array());
        let seed: [u8; 48] = derived[..48].try_into().unwrap();
        let (sk, pk) = keygen_with_limit(&seed, structure, 1 << 8).unwrap();
        csv += &format!(
            "{},{},{},{}\r\n",
            hex(&seed),
            hex(&structure.to_bytes()),
            hex(&sk.to_bytes()),
            hex(pk.as_bytes())
        );
    }
    assert_eq!(
        hex(sha256::Hash::hash(csv.as_bytes()).as_byte_array()),
        "bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a"
    );
}

/// A key generated with a cache is the key generated without one, and cached signatures are the
/// uncached ones, byte for byte.
#[test]
fn cached_signing_matches_uncached() {
    for (depth, cache_depth) in [(6u8, 3u8), (5, 0), (4, 4), (7, 5)] {
        let structure = Structure::balanced(depth).unwrap();
        let s = seed(&format!("cache-{depth}-{cache_depth}"));
        let (sk, pk) = keygen(&s, structure).unwrap();
        let (sk2, pk2, tree) = keygen_with_cache(&s, structure, cache_depth, 1 << 16).unwrap();
        assert_eq!(pk, pk2);
        assert_eq!(sk.to_bytes(), sk2.to_bytes());
        assert_eq!(tree.root(), pk.sf_root());
        for ctr in [0u64, 1, 2, (1 << depth) / 2 + 1, (1 << depth) - 1] {
            let msg = format!("message {ctr}");
            let plain = sign(msg.as_bytes(), b"", &sk, Some(ctr), None).unwrap();
            let cached = sign_with_cache(msg.as_bytes(), b"", &sk, Some(ctr), None, &tree).unwrap();
            assert_eq!(
                plain, cached,
                "depth {depth} cache {cache_depth} counter {ctr}"
            );
            assert!(verify(msg.as_bytes(), &cached, b"", &pk));
            assert_eq!(
                signature_kind(&cached),
                Some(SignatureKind::Stateful {
                    leaf_height: 255 - depth,
                    leaf_index: ctr
                })
            );
        }
        // Past the end of the tree, and without a counter, signing is stateless.
        let stateless = sign_with_cache(b"m", b"", &sk, Some(1 << depth), None, &tree).unwrap();
        assert_eq!(stateless.len(), STATELESS_SIGNATURE_SIZE);
        assert!(verify(b"m", &stateless, b"", &pk));
    }
}

#[test]
fn cache_round_trip_and_mismatch() {
    let structure = Structure::balanced(6).unwrap();
    let (sk, pk, tree) = keygen_with_cache(&seed("rt"), structure, 3, 1 << 16).unwrap();
    let bytes = tree.to_bytes();
    assert_eq!(bytes.len(), 7 + 16 + 8 * 16);
    let parsed = TreeCache::from_bytes(&bytes, &pk.pk_seed()).unwrap();
    assert_eq!(parsed, tree);

    // A flipped cached node no longer hashes to the root.
    let mut corrupt = bytes.clone();
    corrupt[7 + 16 + 5] ^= 1;
    assert!(TreeCache::from_bytes(&corrupt, &pk.pk_seed()).is_none());

    // Another key's cache is refused.
    let (_, _, other) = keygen_with_cache(&seed("other"), structure, 3, 1 << 16).unwrap();
    assert_eq!(
        sign_with_cache(b"m", b"", &sk, Some(0), None, &other),
        Err(Error::CacheMismatch)
    );
}

#[test]
fn stateless_only_keys() {
    let (sk, pk) = keygen_stateless_only(&seed("identity"));
    assert!(is_stateless_only(&pk));
    assert_eq!(pk.sf_root(), [0u8; 16]);
    let sig = sign(b"record", b"RoundTable", &sk, Some(0), None).unwrap();
    assert_eq!(signature_kind(&sig), Some(SignatureKind::Stateless));
    assert!(verify(b"record", &sig, b"RoundTable", &pk));
    assert!(!verify(b"record", &sig, b"other", &pk));

    // The same seeds with their real stateful root: the stateless signature does not carry over.
    let (_, full) = keygen(&seed("identity"), Structure::unbalanced(0)).unwrap();
    assert!(!is_stateless_only(&full));
    assert!(!verify(b"record", &sig, b"RoundTable", &full));

    // A stateful signature by a key with the same seeds and a real tree does not verify against
    // the zero root.
    let (sk3, pk3) = keygen(&seed("identity"), Structure::unbalanced(1)).unwrap();
    let stateful = sign(b"record", b"", &sk3, Some(0), None).unwrap();
    assert!(verify(b"record", &stateful, b"", &pk3));
    let zeroed = {
        let mut b = pk3.to_bytes();
        b[32..].fill(0);
        PublicKey::from_bytes(b)
    };
    assert!(!verify(b"record", &stateful, b"", &zeroed));
}

/// The design's static key: a balanced tree of depth 16 with the depth-10 layer cached. Slow in a
/// debug build; run with `cargo test --release -- --ignored`.
#[test]
#[ignore]
fn depth_16_static_key() {
    let structure = Structure::from_bytes([0x01, 0x10]).unwrap();
    let (sk, pk, tree) = keygen_with_cache(&seed("static"), structure, 10, 1 << 16).unwrap();
    assert_eq!(tree.to_bytes().len(), 7 + 16 + 1024 * 16);
    for ctr in [0u64, 1, 40_000, 65_535] {
        let sig = sign_with_cache(b"spend", b"", &sk, Some(ctr), None, &tree).unwrap();
        assert_eq!(sig.len(), 789);
        assert!(verify(b"spend", &sig, b"", &pk));
    }
    assert_eq!(
        structure.signature_size(Some(65_536)),
        STATELESS_SIGNATURE_SIZE
    );
}
