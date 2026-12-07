use super::*;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

fn key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

fn context() -> Context {
    Context {
        session_id: [1; 32],
        wallet_id: [2; 32],
        network: Network::Regtest,
        members: 3,
        threshold: 2,
        table_created: 1_789_000_000,
        stream_commitment: [3; 32],
        founder: key(4).x_only_public_key(&Secp256k1::new()).0,
        formation_relay_list_hash: [5; 32],
        wallet_relay_list_hash: [6; 32],
        name_hash: table_name_hash("Test table"),
    }
}

#[test]
fn a_table_name_must_be_present_bounded_trimmed_and_printable() {
    validate_table_name("Household reserve").expect("an ordinary name");
    validate_table_name("Ski trip fund 🎿").expect("names are UTF-8, not ASCII");
    validate_table_name(&"n".repeat(MAX_TABLE_NAME_BYTES)).expect("exactly at the bound");

    // The design mandates a name: there is no unnamed table.
    assert_eq!(validate_table_name(""), Err(InvitationError::Malformed));
    assert_eq!(
        validate_table_name(&"n".repeat(MAX_TABLE_NAME_BYTES + 1)),
        Err(InvitationError::Malformed)
    );
    // A multibyte name is bounded in bytes, not characters.
    assert_eq!(
        validate_table_name(&"🎿".repeat(MAX_TABLE_NAME_BYTES)),
        Err(InvitationError::Malformed)
    );
    // Two tables must not be able to look identical in a switcher.
    assert_eq!(
        validate_table_name(" Household reserve"),
        Err(InvitationError::Malformed)
    );
    assert_eq!(
        validate_table_name("Household reserve "),
        Err(InvitationError::Malformed)
    );
    assert_eq!(
        validate_table_name("Household\nreserve"),
        Err(InvitationError::Malformed)
    );
}

#[test]
fn the_name_hash_separates_names_and_survives_a_context_round_trip() {
    assert_ne!(
        table_name_hash("Household reserve"),
        table_name_hash("Household reserves")
    );
    assert_eq!(
        table_name_hash("Household reserve"),
        table_name_hash("Household reserve")
    );

    let context = context();
    let encoded = context.to_bytes();
    assert_eq!(encoded.len(), CONTEXT_BYTES);
    let decoded = Context::from_bytes(&encoded).expect("round trips");
    assert_eq!(decoded, context);
    assert_eq!(decoded.name_hash, table_name_hash("Test table"));
}

#[test]
fn a_context_that_commits_to_a_different_name_is_a_different_context() {
    let mut renamed = context();
    renamed.name_hash = table_name_hash("Ski trip fund");
    assert_ne!(renamed.commitment(), context().commitment());
}
