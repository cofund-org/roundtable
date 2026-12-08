/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! The Mutinynet faucet request, read back the way the faucet reads it. The library itself is
//! built only for a browser, so the file is taken in here by its path.
#[path = "../src/faucet.rs"]
#[allow(dead_code)]
mod faucet;

use faucet::{request, Entropy, Refused, AIRDROP_SATS, FAUCET_KEY};
use nostr::event::{Event, Kind};
use nostr::key::{Keys, SecretKey};
use nostr::nips::nip04;

const ADDRESS: &str = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";

fn entropy(seed: u8) -> Entropy {
    Entropy {
        sender: [seed; 32],
        iv: [seed.wrapping_add(1); 16],
        aux: [seed.wrapping_add(2); 32],
    }
}

/// A stand-in faucet whose secret this test holds.
fn faucet() -> Keys {
    Keys::new(SecretKey::from_slice(&[9; 32]).unwrap())
}

fn event(frame: &str) -> Event {
    let frame: serde_json::Value = serde_json::from_str(frame).unwrap();
    assert_eq!(frame[0], "EVENT");
    Event::from_json(frame[1].to_string()).unwrap()
}

#[test]
fn the_faucet_can_read_the_address_and_amount() {
    let faucet = faucet();
    let frame = request(ADDRESS, &faucet.public_key().to_hex(), &entropy(1), 1_796_000_000).unwrap();
    let event = event(&frame);
    event.verify().unwrap();
    assert_eq!(event.kind, Kind::EncryptedDirectMessage);
    assert_eq!(event.created_at.as_secs(), 1_796_000_000);
    let recipients: Vec<_> = event.tags.public_keys().collect();
    assert_eq!(recipients, vec![faucet.public_key()]);
    let text = nip04::decrypt(faucet.secret_key(), &event.pubkey, &event.content).unwrap();
    assert_eq!(text, format!("bitcoin:{ADDRESS}?amount=0.0001"));
    assert_eq!(AIRDROP_SATS, 10_000);
}

#[test]
fn each_request_has_its_own_sender() {
    let recipient = faucet().public_key().to_hex();
    let first = event(&request(ADDRESS, &recipient, &entropy(1), 1).unwrap());
    let second = event(&request(ADDRESS, &recipient, &entropy(2), 1).unwrap());
    assert_ne!(first.pubkey, second.pubkey);
    assert_ne!(first.content, second.content);
}

#[test]
fn only_a_signet_encoded_address_is_accepted() {
    let recipient = faucet().public_key().to_hex();
    for refused in [
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=1",
        "",
    ] {
        assert_eq!(request(refused, &recipient, &entropy(1), 1), Err(Refused::Address));
    }
}

#[test]
fn an_unusable_sender_key_is_refused() {
    let recipient = faucet().public_key().to_hex();
    let zero = Entropy { sender: [0; 32], iv: [1; 16], aux: [2; 32] };
    assert_eq!(request(ADDRESS, &recipient, &zero, 1), Err(Refused::Sender));
}

#[test]
fn the_built_in_faucet_key_is_a_valid_recipient() {
    assert!(request(ADDRESS, FAUCET_KEY, &entropy(3), 1).is_ok());
}
