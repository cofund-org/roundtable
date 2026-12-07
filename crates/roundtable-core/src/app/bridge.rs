//! Exact scalar encoding for the future application worker boundary.
//!
//! These wrappers always serialize as decimal strings, even for small numbers.
//! They are separate from the existing native command journal/FFI encodings.
//! The envelope module bounds messages and correlates detached replies. No worker
//! transport, review or invocation capability is provided.

mod decimal;
pub mod envelope;
pub(crate) use decimal::*;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

/// Canonical unsigned decimal. Parsing is bounded before scanning the digits.
#[must_use]
pub fn unsigned64(text: &str) -> Option<u64> {
    if text.is_empty()
        || text.len() > 20
        || (text.len() > 1 && text.starts_with('0'))
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

/// Canonical signed decimal, including the asymmetric i64 minimum.
#[must_use]
pub fn signed64(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 20 {
        return None;
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || (digits.starts_with('0') && text != "0")
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

macro_rules! decimal_scalar {
    ($name:ident, $value:ty, $parse:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub struct $name($value);

        impl $name {
            #[must_use]
            pub const fn new(value: $value) -> Self {
                Self(value)
            }

            #[must_use]
            pub const fn get(self) -> $value {
                self.0
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.collect_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct DecimalVisitor;

                impl de::Visitor<'_> for DecimalVisitor {
                    type Value = $name;

                    fn expecting(
                        &self,
                        formatter: &mut core::fmt::Formatter<'_>,
                    ) -> core::fmt::Result {
                        formatter.write_str($description)
                    }

                    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                        // A constant diagnostic never echoes arbitrary wire contents.
                        $parse(value)
                            .map($name)
                            .ok_or_else(|| E::custom($description))
                    }
                }

                // No number visitors/coercion: JSON numbers (including zero) fail.
                // The future outer decoder must enforce its byte bound before
                // allocation, including for escaped strings and nested envelopes.
                deserializer.deserialize_str(DecimalVisitor)
            }
        }
    };
}

decimal_scalar!(
    Unsigned64,
    u64,
    unsigned64,
    "a canonical unsigned 64-bit decimal string"
);
decimal_scalar!(
    Signed64,
    i64,
    signed64,
    "a canonical signed 64-bit decimal string"
);

#[cfg(test)]
mod tests;
