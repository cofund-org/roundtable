//! Validate bounded shape and duplicate keys before allocating the typed graph.
use super::*;
use serde::de::{DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::{collections::BTreeSet, fmt, io};

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> Result<T, Error> {
    preflight(bytes, limit)?;
    serde_json::from_slice(bytes).map_err(|_| Error::Malformed)
}
pub(crate) fn encode<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, Error> {
    let bytes = serialize_limit(value, limit)?;
    preflight(&bytes, limit)?;
    Ok(bytes)
}
/// The legacy command byte-bound check uses numeric u64s; do not run wire shape
/// validation on it or change its native request-digest preimage.
pub(super) fn serialize_limit<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, Error> {
    struct Bounded {
        bytes: Vec<u8>,
        limit: usize,
        full: bool,
    }
    impl io::Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.bytes.len()) {
                self.full = true;
                return Err(io::Error::other("application message byte bound"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Bounded {
        bytes: Vec::new(),
        limit,
        full: false,
    };
    serde_json::to_writer(&mut writer, value).map_err(|_| {
        if writer.full {
            Error::Size
        } else {
            Error::Malformed
        }
    })?;
    Ok(writer.bytes)
}
fn preflight(bytes: &[u8], limit: usize) -> Result<(), Error> {
    // This check precedes JSON parsing, including escaped-string allocation.
    if bytes.is_empty() || bytes.len() > limit {
        return Err(Error::Size);
    }
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let mut nodes = 0;
    Scan {
        depth: 0,
        nodes: &mut nodes,
    }
    .deserialize(&mut d)
    .map_err(|_| Error::Malformed)?;
    d.end().map_err(|_| Error::Malformed)
}
struct Scan<'a> {
    depth: usize,
    nodes: &'a mut usize,
}
impl<'de> DeserializeSeed<'de> for Scan<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        if self.depth > MAX_DEPTH || *self.nodes >= MAX_NODES {
            return Err(de::Error::custom("application shape bound"));
        }
        *self.nodes += 1;
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Scan<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded application data")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<(), E> {
        if v <= u32::MAX as u64 {
            Ok(())
        } else {
            Err(E::custom("64-bit values require decimal strings"))
        }
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<(), E> {
        if let Ok(v) = u64::try_from(v) {
            self.visit_u64(v)
        } else {
            Err(E::custom("signed values require decimal strings"))
        }
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        if v.len() <= MAX_STRING_BYTES {
            Ok(())
        } else {
            Err(E::custom("application string bound"))
        }
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let mut count = 0;
        loop {
            // The next element's visitor refuses before traversing it when full.
            let seed = Element {
                scan: Scan {
                    depth: self.depth + 1,
                    nodes: self.nodes,
                },
                allowed: count < MAX_COLLECTION_ITEMS,
            };
            if a.next_element_seed(seed)?.is_none() {
                return Ok(());
            }
            count += 1;
        }
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<(), A::Error> {
        let mut keys = BTreeSet::new();
        while let Some(key) = a.next_key::<String>()? {
            if key.len() > 128 || keys.len() >= 64 || !keys.insert(key) {
                return Err(de::Error::custom("application field bound or duplicate"));
            }
            a.next_value_seed(Scan {
                depth: self.depth + 1,
                nodes: self.nodes,
            })?;
        }
        Ok(())
    }
}
struct Element<'a> {
    scan: Scan<'a>,
    allowed: bool,
}
impl<'de> DeserializeSeed<'de> for Element<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        if !self.allowed {
            return Err(de::Error::custom("application collection bound"));
        }
        self.scan.deserialize(d)
    }
}
