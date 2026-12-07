use super::*;

#[test]
fn file_contents_bound_before_allocation_and_borrow_without_disclosure() {
    assert_eq!(content_len(0), Err(FileError::Empty));
    for len in [MAX_ATTACHMENT_BYTES as u64 + 1, u32::MAX as u64, u64::MAX] {
        assert_eq!(content_len(len), Err(FileError::TooLarge));
    }
    assert_eq!(content_len(MAX_ATTACHMENT_BYTES as u64), Ok(131_072));
    let bytes = b"synthetic bearer contents";
    let value = Contents::new(bytes).unwrap();
    assert_eq!(value.as_bytes().as_ptr(), bytes.as_ptr());
    assert_eq!(value.as_bytes(), bytes);
    assert_eq!(format!("{value:?}"), "Contents { len: 25 }");
    assert!(Contents::new(&[]).is_err());
    assert!(Contents::new(&vec![0; MAX_ATTACHMENT_BYTES]).is_ok());
    assert!(Contents::new(&vec![0; MAX_ATTACHMENT_BYTES + 1]).is_err());
}

#[test]
fn file_classification_preserves_precedence_and_bounds_authenticated_callback() {
    for prefix in [b"RTBLRCV1".as_slice(), b"RTBLF445".as_slice()] {
        let mut bytes = prefix.to_vec();
        bytes.resize(MAX_INVITATION_BYTES + 1, 0);
        assert_eq!(
            classify_for_restore(&bytes, |_| panic!("wrong decoder")),
            UserFileKind::Table
        );
        assert_eq!(invitation_encoding(&bytes), Err(FileError::WrongKind));
    }
    assert_eq!(
        classify_for_restore(b"RTI3", |_| panic!("wrong decoder")),
        UserFileKind::Invitation
    );
    assert_eq!(invitation_encoding(b"RTI3"), Ok(InvitationEncoding::Legacy));
    assert!(!table_prefix(b"RTBLSEED"));
    assert_eq!(
        classify_for_restore(b"RTBLSEED", |_| false),
        UserFileKind::Unknown
    );
    let mut calls = 0;
    let maximum = vec![0; MAX_NEGOTIATED_INVITATION_BYTES];
    assert_eq!(
        classify_for_restore(&maximum, |bytes| {
            calls += 1;
            assert_eq!(bytes.as_ptr(), maximum.as_ptr());
            true
        }),
        UserFileKind::Invitation
    );
    assert_eq!(calls, 1);
    assert_eq!(
        classify_for_restore(&vec![0; MAX_NEGOTIATED_INVITATION_BYTES + 1], |_| panic!(
            "unbounded decoder"
        )),
        UserFileKind::Unknown
    );
    assert_eq!(
        invitation_encoding(&vec![0; MAX_INVITATION_BYTES + 1]),
        Err(FileError::TooLarge)
    );
    assert_eq!(
        invitation_encoding(&maximum),
        Ok(InvitationEncoding::Negotiated)
    );
    // Dispatch does not claim this is a valid invitation: the exact decoder must reject it.
    assert_eq!(invitation_encoding(&[]), Ok(InvitationEncoding::Negotiated));
    assert_eq!(classify_for_restore(&[], |_| false), UserFileKind::Unknown);
}

#[test]
fn frost_framing_keeps_frozen_bytes_limits_and_version_refusals() {
    let frozen = b"RTBLF445\x01\x00\x07\xff";
    assert_eq!(frame_frost(&[0, 7, 255]).unwrap(), frozen);
    let payload = frost_payload(frozen).unwrap();
    assert_eq!(payload, &[0, 7, 255]);
    assert_eq!(payload.as_ptr(), frozen[9..].as_ptr());
    assert_eq!(frame_frost(&[]), Err(FileError::Empty));
    let maximum = frame_frost(&vec![42; MAX_FROST_RECOVERY_BYTES - 9]).unwrap();
    assert_eq!(maximum.len(), MAX_FROST_RECOVERY_BYTES);
    assert_eq!(
        frost_payload(&maximum).unwrap().len(),
        MAX_FROST_RECOVERY_BYTES - 9
    );
    assert_eq!(
        frame_frost(&vec![42; MAX_FROST_RECOVERY_BYTES - 8]),
        Err(FileError::TooLarge)
    );
    let mut oversized = maximum.clone();
    oversized.push(42);
    assert_eq!(frost_payload(&oversized), Err(FileError::Malformed));
    for len in 0..=9 {
        assert_eq!(frost_payload(&frozen[..len]), Err(FileError::Malformed));
    }
    for version in [0, 2, 255] {
        let mut bytes = frozen.to_vec();
        bytes[8] = version;
        assert_eq!(frost_payload(&bytes), Err(FileError::Malformed));
    }
    let mut wrong_kind = frozen.to_vec();
    wrong_kind[..8].copy_from_slice(b"RTBLRCV1");
    assert_eq!(frost_payload(&wrong_kind), Err(FileError::Malformed));
}

#[test]
fn sealed_framing_preserves_ciphertext_without_claiming_authentication() {
    let frozen = b"RTBLRCV1\x02\x00\x07\xff";
    let payload = &[2, 0, 7, 255];
    assert_eq!(frame_sealed(payload).unwrap(), frozen);
    assert_eq!(sealed_payload(frozen).unwrap(), payload);
    assert_eq!(
        sealed_payload(frozen).unwrap().as_ptr(),
        frozen[8..].as_ptr()
    );
    assert_eq!(
        sealed_payload(b"RTBLF445\x01\x01"),
        Err(FileError::WrongKind)
    );
    assert_eq!(sealed_payload(b"RTBLRCV"), Err(FileError::WrongKind));
    // Structural recognition never turns an empty payload into authenticated recovery.
    assert!(sealed_payload(b"RTBLRCV1").unwrap().is_empty());
    let maximum = vec![42; MAX_ATTACHMENT_BYTES - 8];
    assert_eq!(frame_sealed(&maximum).unwrap().len(), MAX_ATTACHMENT_BYTES);
    assert_eq!(
        frame_sealed(&vec![42; MAX_ATTACHMENT_BYTES - 7]),
        Err(FileError::TooLarge)
    );
}
