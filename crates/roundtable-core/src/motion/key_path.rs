//! Public BIP-341 message derivation from one current transaction and prevout
//! snapshot. This does not resolve wallet ownership or grant signing authority.
use bitcoin::hashes::Hash;
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{Transaction, TxOut};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Inputs,
    Sighash,
}

/// Derive every default key-path message in input order. One call borrows one
/// immutable transaction and prevout set; no hash or observation survives it.
/// Callers still perform their current wallet, policy and approval checks.
pub fn signature_messages(tx: &Transaction, prevouts: &[TxOut]) -> Result<Vec<[u8; 32]>, Error> {
    if !(1..=super::sign_protocol::MAX_INPUTS).contains(&tx.input.len())
        || prevouts.len() != tx.input.len()
    {
        return Err(Error::Inputs);
    }
    let mut cache = SighashCache::new(tx);
    let prevouts = Prevouts::All(prevouts);
    (0..tx.input.len())
        .map(|index| {
            cache
                .taproot_key_spend_signature_hash(index, &prevouts, TapSighashType::Default)
                .map(|hash| hash.to_byte_array())
                .map_err(|_| Error::Sighash)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, TxIn, Txid, Witness,
    };

    fn fixture(count: usize) -> (Transaction, Vec<TxOut>) {
        let mut script = vec![0x51, 0x20];
        script.extend([2; 32]);
        let prevouts = (0..count)
            .map(|index| TxOut {
                value: Amount::from_sat(10_000 + index as u64),
                script_pubkey: ScriptBuf::from_bytes(script.clone()),
            })
            .collect::<Vec<_>>();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: (0..count)
                .map(|index| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([index as u8 + 1; 32]),
                        vout: index as u32,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(9_000 * count as u64),
                script_pubkey: ScriptBuf::from_bytes(script),
            }],
        };
        (tx, prevouts)
    }

    // The previous caller rebuilt this standard-library cache for every input.
    // Keep that independent per-input path as the equivalence oracle.
    fn independently_hashed(tx: &Transaction, prevouts: &[TxOut]) -> Vec<[u8; 32]> {
        (0..tx.input.len())
            .map(|index| {
                SighashCache::new(tx)
                    .taproot_key_spend_signature_hash(
                        index,
                        &Prevouts::All(prevouts),
                        TapSighashType::Default,
                    )
                    .unwrap()
                    .to_byte_array()
            })
            .collect()
    }

    #[test]
    fn batch_matches_independent_messages_through_the_supported_maximum() {
        for count in [1, 2, 32] {
            let (tx, prevouts) = fixture(count);
            let messages = signature_messages(&tx, &prevouts).unwrap();
            assert_eq!(messages, independently_hashed(&tx, &prevouts));
            assert_eq!(
                messages
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len(),
                count
            );
        }
    }

    #[test]
    fn each_call_uses_its_current_transaction_and_prevouts() {
        let (tx, prevouts) = fixture(32);
        let original = signature_messages(&tx, &prevouts).unwrap();
        for change in 0..10 {
            let (mut tx, mut prevouts) = (tx.clone(), prevouts.clone());
            match change {
                0 => tx.version = transaction::Version::ONE,
                1 => tx.lock_time = absolute::LockTime::from_consensus(1),
                2 => tx.input[0].sequence = Sequence(42),
                3 => tx.input[0].previous_output.vout += 1,
                4 => tx.output[0].value += Amount::from_sat(1),
                5 => tx.output[0]
                    .script_pubkey
                    .push_opcode(bitcoin::opcodes::all::OP_DROP),
                6 => tx.input.swap(0, 1),
                7 => prevouts[0].value += Amount::from_sat(1),
                8 => prevouts[0]
                    .script_pubkey
                    .push_opcode(bitcoin::opcodes::all::OP_DROP),
                9 => prevouts.swap(0, 1),
                _ => unreachable!(),
            }
            let changed = signature_messages(&tx, &prevouts).unwrap();
            assert_eq!(changed, independently_hashed(&tx, &prevouts));
            assert!(changed.iter().zip(&original).all(|(new, old)| new != old));
        }
        assert_eq!(signature_messages(&tx, &prevouts).unwrap(), original);
    }

    #[test]
    fn missing_extra_empty_and_oversized_inputs_are_refused() {
        for count in [1, 2, 32] {
            let (tx, mut prevouts) = fixture(count);
            assert_eq!(
                signature_messages(&tx, &prevouts[..count - 1]),
                Err(Error::Inputs)
            );
            prevouts.push(prevouts[0].clone());
            assert_eq!(signature_messages(&tx, &prevouts), Err(Error::Inputs));
        }
        for count in [0, 33] {
            let (tx, prevouts) = fixture(count);
            assert_eq!(signature_messages(&tx, &prevouts), Err(Error::Inputs));
        }
    }
}
