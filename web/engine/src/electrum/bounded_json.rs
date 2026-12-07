// SPDX-License-Identifier: MIT OR Apache-2.0
// Based on the reviewed native budget visitor; see PROVENANCE.json.
//! Allocation-aware JSON Value construction for a caller-owned response budget.
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;
use std::sync::Arc;

/// A conservative allocation reservation callback. False terminates parsing.
pub type ResponseBudget = Arc<dyn Fn(usize) -> bool + Send + Sync>;

pub(crate) fn parse(text: &str, budget: &ResponseBudget) -> Result<Value, serde_json::Error> {
    let mut parser = serde_json::Deserializer::from_str(text);
    let value = Seed(budget).deserialize(&mut parser)?;
    parser.end()?;
    Ok(value)
}
fn charge<E: de::Error>(budget: &ResponseBudget, bytes: usize) -> Result<(), E> {
    if budget(bytes) {
        Ok(())
    } else {
        Err(E::custom("response retained-memory budget exceeded"))
    }
}
#[derive(Clone, Copy)]
struct Seed<'a>(&'a ResponseBudget);
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = Value;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        charge(self.0, std::mem::size_of::<Value>())?;
        deserializer.deserialize_any(ValueVisitor(self.0))
    }
}
struct ValueVisitor<'a>(&'a ResponseBudget);
impl<'de> Visitor<'de> for ValueVisitor<'_> {
    type Value = Value;
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("budgeted JSON value")
    }
    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite JSON number"))
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        charge(self.0, value.len())?;
        Ok(Value::String(value.to_owned()))
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        charge(self.0, value.capacity())?;
        Ok(Value::String(value))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        charge(self.0, std::mem::size_of::<Value>() * 8)?;
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(Seed(self.0))? {
            // Covers amortized vector capacity before growing it. The element's
            // own allocations were reserved by its seed before construction.
            charge(self.0, std::mem::size_of::<Value>() * 2)?;
            values.push(value);
        }
        Ok(Value::Array(values))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        charge(self.0, 2048)?;
        let mut values = Map::new();
        while let Some(key) = map.next_key_seed(KeySeed(self.0))? {
            if values.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON object key"));
            }
            // Conservative B-tree/hash-map node, key and value storage overhead.
            charge(self.0, 256)?;
            let value = map.next_value_seed(Seed(self.0))?;
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}
struct KeySeed<'a>(&'a ResponseBudget);
impl<'de> DeserializeSeed<'de> for KeySeed<'_> {
    type Value = String;
    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<String, D::Error> {
        deserializer.deserialize_str(KeyVisitor(self.0))
    }
}
struct KeyVisitor<'a>(&'a ResponseBudget);
impl Visitor<'_> for KeyVisitor<'_> {
    type Value = String;
    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("budgeted JSON key")
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
        charge(self.0, value.len())?;
        Ok(value.to_owned())
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<String, E> {
        charge(self.0, value.capacity())?;
        Ok(value)
    }
}
