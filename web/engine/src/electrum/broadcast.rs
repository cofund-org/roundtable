//! Classification of a definite, correlated RPC error, without retaining prose.
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BroadcastError {
    AlreadyKnown,
    NonFinal,
    FeePolicy,
    InputsUnavailable,
    Other,
}
impl BroadcastError {
    pub fn from_error(value: &Value) -> Option<Self> {
        value.get("code")?.as_i64()?;
        let message = value.get("message")?.as_str()?;
        if message.len() > 512 {
            return None;
        }
        let normalized = message.to_ascii_lowercase();
        let has = |needles: &[&str]| needles.iter().any(|n| normalized.contains(n));
        Some(
            if has(&[
                "already in mempool",
                "already known",
                "already in block chain",
                "already in blockchain",
                "txn-already-known",
                "transaction already in",
            ]) {
                Self::AlreadyKnown
            } else if has(&["non-final", "nonfinal", "non-bip68-final"]) {
                Self::NonFinal
            } else if has(&[
                "insufficient fee",
                "min relay fee",
                "minimum relay fee",
                "feerate",
                "fee rate",
            ]) {
                Self::FeePolicy
            } else if has(&[
                "missing inputs",
                "inputs-missingorspent",
                "mempool conflict",
                "txn-mempool-conflict",
            ]) {
                Self::InputsUnavailable
            } else {
                Self::Other
            },
        )
    }
    /// Fixed compatibility text for the native ElectrumApi error boundary.
    /// These are local categories, not a verbatim backend message.
    pub fn compatibility_message(self) -> &'static str {
        match self {
            Self::AlreadyKnown => "already known",
            Self::NonFinal => "non-final",
            Self::FeePolicy => "minimum relay fee",
            Self::InputsUnavailable => "missing inputs",
            Self::Other => "rejected by node",
        }
    }
}
