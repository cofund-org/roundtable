use super::*;
use bitcoin::base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::hashes::hex::FromHex;

#[test]
fn sealed_recovery_matches_independent_ciphertext_and_existing_file_format() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../roundtable/tests/fixtures/nip44/nip44.vectors.json"
    ))
    .unwrap();
    for vector in vectors["v2"]["valid"]["encrypt_decrypt"]
        .as_array()
        .unwrap()
    {
        let key: [u8; 32] = Vec::from_hex(vector["conversation_key"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let nonce: [u8; 32] = Vec::from_hex(vector["nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let plaintext = vector["plaintext"].as_str().unwrap().as_bytes();
        let mut expected = b"RTBLRCV1".to_vec();
        expected.extend_from_slice(
            &STANDARD
                .decode(vector["payload"].as_str().unwrap())
                .unwrap(),
        );
        assert_eq!(seal(&key, plaintext, &nonce).unwrap(), expected);
        assert_eq!(
            Sealed::parse(&expected).unwrap().open(&key).unwrap(),
            plaintext
        );
    }
}

#[test]
fn sealed_recovery_distinguishes_framing_cipher_and_wrong_custody_failures() {
    let key = [11; 32];
    let sealed = seal(&key, b"public agreement bytes", &[12; 32]).unwrap();
    for raw in [b"".as_slice(), b"RTBLF445", &sealed[1..]] {
        assert_eq!(Sealed::parse(raw).unwrap_err(), FileError::WrongKind);
    }
    assert_eq!(
        Sealed::parse(&sealed).unwrap().open(&[13; 32]),
        Err(Nip44Error::Authentication)
    );
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(
        Sealed::parse(&tampered).unwrap().open(&key),
        Err(Nip44Error::Authentication)
    );
    let mut version = sealed.clone();
    version[8] = 1;
    assert_eq!(
        Sealed::parse(&version).unwrap().open(&key),
        Err(Nip44Error::Payload)
    );
    assert_eq!(
        Sealed::parse(b"RTBLRCV1").unwrap().open(&key),
        Err(Nip44Error::Payload)
    );
    assert!(Sealed::parse(&sealed[..sealed.len() - 1])
        .unwrap()
        .open(&key)
        .is_err());
}

#[test]
fn sealed_recovery_enforces_plaintext_and_ciphertext_caps() {
    let key = [31; 32];
    for plain in [vec![], vec![7; 65_536]] {
        assert_eq!(
            seal(&key, &plain, &[32; 32]),
            Err(SealError::Cipher(Nip44Error::PlaintextLength))
        );
    }
    let plain = vec![7; 65_535];
    let sealed = seal(&key, &plain, &[32; 32]).unwrap();
    assert_eq!(sealed.len(), 8 + 65_603);
    assert_eq!(Sealed::parse(&sealed).unwrap().open(&key).unwrap(), plain);
    let mut too_big = sealed;
    too_big.push(0);
    assert_eq!(
        Sealed::parse(&too_big).unwrap().open(&key),
        Err(Nip44Error::Payload)
    );
}

#[test]
fn sealed_recovery_authenticates_bytes_without_claiming_agreement_validation() {
    let not_an_agreement = b"not a canonical negotiation archive";
    let key = [41; 32];
    let sealed = seal(&key, not_an_agreement, &[42; 32]).unwrap();
    let parsed = Sealed::parse(&sealed).unwrap();
    assert_eq!(format!("{parsed:?}"), "Sealed { payload_len: 131 }");
    // This API cannot return a verified agreement or a permission to install.
    // Native import must still reject these authenticated but invalid bytes.
    assert_eq!(parsed.open(&key).unwrap(), not_an_agreement);
}
