//! One fallible adapter for the platform's cryptographic random source.
//!
//! There is no application PRNG, deterministic production fallback, or entropy
//! health claim here. Protocol code should retain its injectable entropy port;
//! native/browser host adapters choose this implementation at their boundary.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The platform could not supply the requested cryptographic bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

impl core::fmt::Display for EntropyUnavailable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("system entropy is unavailable")
    }
}
impl std::error::Error for EntropyUnavailable {}

/// Fill the entire output using the platform's cryptographic random source.
///
/// # Errors
///
/// Returns [`EntropyUnavailable`] on any source failure. The caller must not
/// create, sign, seal or advertise a value using a failed fill. On failure the
/// output is cleared so a partial source result cannot escape as valid entropy.
/// This clearing is a buffer contract, not a secret-memory-erasure guarantee.
pub fn fill(output: &mut [u8]) -> Result<(), EntropyUnavailable> {
    fill_from(output, platform_getrandom::getrandom)
}

fn fill_from<E>(
    output: &mut [u8],
    source: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<(), EntropyUnavailable> {
    source(output).map_err(|_| {
        output.fill(0);
        EntropyUnavailable
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_source_failure_never_returns_success_or_partial_bytes() {
        let mut output = [3; 32];
        let mut calls = 0;
        let result = fill_from(&mut output, |bytes| {
            calls += 1;
            bytes[..8].fill(9);
            Err(())
        });
        assert_eq!(result, Err(EntropyUnavailable));
        assert_eq!(output, [0; 32]);
        assert_eq!(calls, 1, "failure cannot trigger a fallback or retry");
    }

    #[test]
    fn source_success_preserves_exact_bytes_without_reinterpretation() {
        let mut output = [0; 32];
        fill_from(&mut output, |bytes| {
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = i as u8;
            }
            Ok::<_, ()>(())
        })
        .unwrap();
        assert_eq!(output, core::array::from_fn(|i| i as u8));
    }

    #[test]
    fn host_source_accepts_supported_buffer_sizes() {
        // Integration smoke only; random samples cannot certify source quality.
        for length in [0, 4, 16, 32, 8193] {
            fill(&mut vec![0; length]).unwrap();
        }
    }
}
