use super::{Signed64, Unsigned64};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

// deserialize_with deliberately makes an optional field's key mandatory.
// Explicit null is distinct from a missing part of an incomplete observation.
pub(crate) fn required_option<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

macro_rules! decimal {
    ($module:ident, $type:ty, $wrapper:ident) => {
        pub(crate) mod $module {
            use super::*;
            pub fn serialize<S: Serializer>(v: &$type, s: S) -> Result<S::Ok, S::Error> {
                $wrapper::new(*v).serialize(s)
            }
            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<$type, D::Error> {
                $wrapper::deserialize(d).map($wrapper::get)
            }
        }
    };
}
decimal!(decimal_u64, u64, Unsigned64);
decimal!(decimal_i64, i64, Signed64);
pub(crate) mod optional_u64 {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        v.map(Unsigned64::new).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        Option::<Unsigned64>::deserialize(d).map(|v| v.map(Unsigned64::get))
    }
}

use crate::app::observations::Payment;
// The original Payment serializer is used in native records and review identity.
// This remote adapter cannot change those bytes.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Payment", deny_unknown_fields)]
struct PaymentWire {
    txid: String,
    recipient: String,
    #[serde(with = "decimal_u64")]
    amount_sat: u64,
    #[serde(with = "decimal_u64")]
    fee_sat: u64,
    #[serde(with = "decimal_u64")]
    total_input_sat: u64,
    #[serde(with = "decimal_u64")]
    change_sat: u64,
    #[serde(with = "decimal_u64")]
    maximum_finalized_vbytes: u64,
    #[serde(with = "decimal_u64")]
    maximum_fee_rate_sat_per_kwu: u64,
    explicitly_rbf: bool,
    absolute_lock_time: u32,
    #[serde(default, with = "optional_u64", skip_serializing_if = "Option::is_none")]
    self_transfer_sat: Option<u64>,
}
pub(crate) mod payment {
    use super::*;
    pub fn serialize<S: Serializer>(v: &Payment, s: S) -> Result<S::Ok, S::Error> {
        PaymentWire::serialize(v, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Payment, D::Error> {
        PaymentWire::deserialize(d)
    }
}
pub(crate) mod payment_optional {
    use super::*;
    #[derive(Deserialize)]
    struct Owned(#[serde(with = "PaymentWire")] Payment);
    #[derive(Serialize)]
    struct Borrowed<'a>(#[serde(with = "PaymentWire")] &'a Payment);
    pub fn serialize<S: Serializer>(v: &Option<Payment>, s: S) -> Result<S::Ok, S::Error> {
        v.as_ref().map(Borrowed).serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Payment>, D::Error> {
        Option::<Owned>::deserialize(d).map(|v| v.map(|v| v.0))
    }
}
