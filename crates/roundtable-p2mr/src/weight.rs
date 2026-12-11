//! Weights, input limits and the fee floor (spec §7).

use crate::signing::{STATEFUL_SIGNATURE_SIZE, STATELESS_SIGNATURE_SIZE};

/// The standard transaction weight limit.
pub const MAX_STANDARD_WEIGHT: u64 = 400_000;
/// The most outputs a spend may have.
pub const MAX_OUTPUTS: usize = 32;
/// The weight of a P2MR output: 8 value + 1 script length + 34 script, times 4.
pub const P2MR_OUTPUT_WEIGHT: u64 = 4 * (8 + 1 + 34);
/// The node's dust threshold for a P2MR output, in satoshis.
pub const DUST_THRESHOLD_SAT: u64 = 330;

/// The length of Bitcoin's compact size encoding of `n`.
pub fn compact_size_len(n: u64) -> u64 {
    match n {
        0..=252 => 1,
        253..=0xFFFF => 3,
        0x1_0000..=0xFFFF_FFFF => 5,
        _ => 9,
    }
}

/// The size of the leaf script of a k-of-n leaf.
pub fn leaf_size(n: u8) -> u64 {
    51 * u64::from(n) + 2
}

/// The weight of one input whose `k` signatures have the given sizes (with hash type), in a
/// k-of-n leaf: the non-witness input, the witness item count, the empty items, the
/// signatures, the leaf and the 33-byte control block.
pub fn input_weight(n: u8, signature_sizes: &[usize]) -> u64 {
    let k = signature_sizes.len() as u64;
    let non_witness = 4 * (32 + 4 + 1 + 4);
    let items = u64::from(n) + 2;
    let mut witness = compact_size_len(items);
    witness += u64::from(n) - k;
    for size in signature_sizes {
        witness += compact_size_len(*size as u64) + *size as u64;
    }
    let leaf = leaf_size(n);
    witness += compact_size_len(leaf) + leaf;
    witness += 1 + 33;
    non_witness + witness
}

/// The worst-case weight of one input: every signer stateless.
pub fn worst_case_input_weight(k: u8, n: u8) -> u64 {
    input_weight(n, &vec![STATELESS_SIGNATURE_SIZE; usize::from(k)])
}

/// The weight of one input with every signer stateful.
pub fn stateful_input_weight(k: u8, n: u8) -> u64 {
    input_weight(n, &vec![STATEFUL_SIGNATURE_SIZE; usize::from(k)])
}

/// The weight of a segwit transaction's fixed part with the given numbers of inputs and outputs:
/// version, locktime, marker and flag, and the input and output counts.
pub fn fixed_weight(inputs: usize, outputs: usize) -> u64 {
    4 * (4 + 4 + compact_size_len(inputs as u64) + compact_size_len(outputs as u64)) + 2
}

/// A spend's weight from its input weights and number of P2MR outputs.
pub fn transaction_weight(input_weights: &[u64], outputs: usize) -> u64 {
    fixed_weight(input_weights.len(), outputs)
        + input_weights.iter().sum::<u64>()
        + P2MR_OUTPUT_WEIGHT * outputs as u64
}

/// Virtual size, rounded up.
pub fn vsize(weight: u64) -> u64 {
    weight.div_ceil(4)
}

/// The most inputs a spend of a k-of-n table may have.
pub fn max_inputs(k: u8, n: u8) -> usize {
    if k >= 3 || n >= 5 {
        20
    } else {
        30
    }
}

/// Whether a spend with `inputs` inputs and `outputs` P2MR outputs is within the limits, even if
/// every signer signs statelessly.
pub fn within_limits(k: u8, n: u8, inputs: usize, outputs: usize) -> bool {
    if inputs == 0 || inputs > max_inputs(k, n) || outputs == 0 || outputs > MAX_OUTPUTS {
        return false;
    }
    let worst = vec![worst_case_input_weight(k, n); inputs];
    transaction_weight(&worst, outputs) <= MAX_STANDARD_WEIGHT
}

/// The fee floor (spec §7): the live minimum fee rate, in satoshis per 1,000 vbytes, times the
/// worst-case vsize, rounded up. The caller adds 0 to 2% random noise.
pub fn fee_floor(min_rate_sat_per_kvb: u64, worst_case_weight: u64) -> u64 {
    (min_rate_sat_per_kvb * vsize(worst_case_weight)).div_ceil(1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worst-case input weights of the specification.
    #[test]
    fn worst_case_input_weights() {
        assert_eq!(worst_case_input_weight(2, 2), 11_866);
        assert_eq!(worst_case_input_weight(2, 3), 11_918);
        assert_eq!(worst_case_input_weight(3, 5), 17_804);
    }

    /// One input, two P2MR outputs: the sizes of the design.
    #[test]
    fn spend_sizes() {
        for (k, n, stateful, stateless) in
            [(2, 2, 569, 3_063), (2, 3, 582, 3_076), (3, 5, 807, 4_548)]
        {
            let w = transaction_weight(&[stateful_input_weight(k, n)], 2);
            assert_eq!(vsize(w), stateful, "{k}-of-{n} stateful");
            let w = transaction_weight(&[worst_case_input_weight(k, n)], 2);
            assert_eq!(vsize(w), stateless, "{k}-of-{n} stateless");
        }
    }

    #[test]
    fn limits() {
        assert!(within_limits(2, 3, 30, 32));
        assert!(!within_limits(2, 3, 31, 2));
        assert!(within_limits(3, 5, 20, 32));
        assert!(!within_limits(3, 5, 21, 2));
        assert!(!within_limits(2, 2, 1, 33));
    }

    #[test]
    fn floor() {
        // 1 sat/vB on a 3,076 vB worst case.
        let w = transaction_weight(&[worst_case_input_weight(2, 3)], 2);
        assert_eq!(fee_floor(1_000, w), 3_076);
        assert_eq!(fee_floor(100, w), 308);
    }
}
