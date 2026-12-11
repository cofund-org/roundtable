//! Bounded method inventory and compatibility checks for the existing 1.4–1.6 contract.
use crate::electrum::{Error, MAX_MESSAGE_BYTES};
use bitcoin::{
    block::Header,
    consensus::{deserialize, encode::serialize_hex},
    hashes::{sha256d, Hash, HashEngine},
    hex::FromHex,
    Transaction, TxMerkleNode, Txid,
};
use electrum_streaming_client::{request::Custom, ElectrumScriptHash};
use roundtable_core::transport::memory::MemoryGuard;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Clone, Debug)]
pub enum Command {
    Version,
    Ping,
    Header(u32),
    Headers {
        start: u32,
        count: u32,
    },
    HeadersSubscribe,
    History(ElectrumScriptHash),
    Unspent(ElectrumScriptHash),
    Balance(ElectrumScriptHash),
    ScriptSubscribe(ElectrumScriptHash),
    ScriptUnsubscribe(ElectrumScriptHash),
    Transaction(Txid),
    Merkle {
        txid: Txid,
        height: u32,
        root: TxMerkleNode,
    },
    /// Structurally checked path only, for the existing BDK adapter which owns
    /// its header/reorg cache and performs membership verification itself.
    /// This result cannot be used as a verified confirmation or signing fact.
    UnverifiedMerklePath {
        txid: Txid,
        height: u32,
    },
    Broadcast(Arc<Transaction>),
    EstimateFee {
        blocks: u32,
        mode: Option<FeeMode>,
    },
    /// `blockchain.relayfee`: the server's minimum relay fee, BTC per kvB.
    RelayFee,
    /// `mempool.get_info` (protocol 1.6): the mempool minimum, minimum relay and incremental
    /// relay fees, BTC per kvB. Post-quantum tables price their fee floor at the larger of the
    /// first two.
    MempoolInfo,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeeMode {
    Conservative,
    Economical,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protocol {
    Legacy,
    Modern,
}
pub(crate) enum Class {
    Value,
    Version(Protocol),
    FeeUnavailable,
}
impl Command {
    pub(crate) fn reservation(&self) -> Result<usize, Error> {
        match self {
            Self::Broadcast(tx) => tx
                .total_size()
                .checked_mul(12)
                .and_then(|n| n.checked_add(4096))
                .ok_or(Error::Limit),
            _ => Ok(4096),
        }
    }
    pub(crate) fn request(&self) -> Result<Custom, Error> {
        let (method, params) = match self {
            Self::Version => (
                "server.version",
                vec![json!("RoundTable"), json!(["1.4", "1.6"])],
            ),
            Self::Ping => ("server.ping", vec![]),
            Self::Header(height) => ("blockchain.block.header", vec![json!(height)]),
            Self::Headers { start, count } => {
                if *count == 0
                    || *count as usize > MAX_MESSAGE_BYTES / 160
                    || start.checked_add(*count - 1).is_none()
                {
                    return Err(Error::Limit);
                }
                ("blockchain.block.headers", vec![json!(start), json!(count)])
            }
            Self::HeadersSubscribe => ("blockchain.headers.subscribe", vec![]),
            Self::History(hash) => (
                "blockchain.scripthash.get_history",
                vec![json!(hash.to_string())],
            ),
            Self::Unspent(hash) => (
                "blockchain.scripthash.listunspent",
                vec![json!(hash.to_string())],
            ),
            Self::Balance(hash) => (
                "blockchain.scripthash.get_balance",
                vec![json!(hash.to_string())],
            ),
            Self::ScriptSubscribe(hash) => (
                "blockchain.scripthash.subscribe",
                vec![json!(hash.to_string())],
            ),
            Self::ScriptUnsubscribe(hash) => (
                "blockchain.scripthash.unsubscribe",
                vec![json!(hash.to_string())],
            ),
            Self::Transaction(id) => ("blockchain.transaction.get", vec![json!(id), json!(false)]),
            Self::Merkle { txid, height, .. } | Self::UnverifiedMerklePath { txid, height } => (
                "blockchain.transaction.get_merkle",
                vec![json!(txid), json!(height)],
            ),
            Self::Broadcast(tx) => {
                if tx.total_size() > MAX_MESSAGE_BYTES / 2 - 1024 {
                    return Err(Error::Limit);
                }
                (
                    "blockchain.transaction.broadcast",
                    vec![json!(serialize_hex(tx.as_ref()))],
                )
            }
            Self::EstimateFee { blocks, mode } => {
                if *blocks == 0 {
                    return Err(Error::Validation);
                }
                let mut params = vec![json!(blocks)];
                if let Some(mode) = mode {
                    params.push(json!(match mode {
                        FeeMode::Conservative => "CONSERVATIVE",
                        FeeMode::Economical => "ECONOMICAL",
                    }));
                }
                ("blockchain.estimatefee", params)
            }
            // The Electrum method is `blockchain.relayfee`; there is no `server.relayfee`.
            Self::RelayFee => ("blockchain.relayfee", vec![]),
            Self::MempoolInfo => ("mempool.get_info", vec![]),
        };
        Ok(Custom {
            method: method.into(),
            params,
        })
    }
    pub(crate) fn validate(
        &self,
        v: &Value,
        protocol: Option<Protocol>,
        memory: &MemoryGuard,
    ) -> Result<Class, Error> {
        match self {
            Self::Version => {
                let a = v
                    .as_array()
                    .filter(|a| a.len() == 2)
                    .ok_or(Error::Validation)?;
                a[0].as_str().ok_or(Error::Validation)?;
                let text = a[1]
                    .as_str()
                    .filter(|s| s.len() <= 32)
                    .ok_or(Error::Validation)?;
                let parts = text
                    .split('.')
                    .map(str::parse::<u32>)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Error::Validation)?;
                let p = match parts.as_slice() {
                    [1, 4..=5] | [1, 4..=5, _] => Protocol::Legacy,
                    [1, 6] | [1, 6, 0] => Protocol::Modern,
                    _ => return Err(Error::Version),
                };
                return Ok(Class::Version(p));
            }
            Self::Ping => {
                if !v.is_null() {
                    return Err(Error::Validation);
                }
            }
            Self::Header(_) => {
                header(v)?;
            }
            Self::Headers { count, .. } => {
                let n = uint(&v["count"])?;
                uint(&v["max"])?;
                if n > u64::from(*count) {
                    return Err(Error::Validation);
                }
                match protocol.ok_or(Error::Version)? {
                    Protocol::Modern => {
                        let values = v["headers"].as_array().ok_or(Error::Validation)?;
                        if n != values.len() as u64 {
                            return Err(Error::Validation);
                        }
                        for h in values {
                            header(h)?;
                        }
                    }
                    Protocol::Legacy => {
                        let text = v["hex"].as_str().ok_or(Error::Validation)?;
                        if n.checked_mul(160) != Some(text.len() as u64) {
                            return Err(Error::Validation);
                        }
                        for bytes in text.as_bytes().chunks_exact(160) {
                            let text = std::str::from_utf8(bytes).map_err(|_| Error::Validation)?;
                            header_text(text)?;
                        }
                    }
                }
            }
            Self::HeadersSubscribe => {
                u32val(&v["height"])?;
                header(&v["hex"])?;
            }
            Self::History(_) => {
                for entry in v.as_array().ok_or(Error::Validation)? {
                    let h = entry["height"]
                        .as_i64()
                        .filter(|h| (-1..=i64::from(i32::MAX)).contains(h))
                        .ok_or(Error::Validation)?;
                    let _ = h;
                    txid(&entry["tx_hash"])?;
                    if let Some(f) = entry.get("fee").filter(|f| !f.is_null()) {
                        uint(f)?;
                    }
                }
            }
            Self::Unspent(_) => {
                for entry in v.as_array().ok_or(Error::Validation)? {
                    u32val(&entry["height"])?;
                    u32val(&entry["tx_pos"])?;
                    uint(&entry["value"])?;
                    txid(&entry["tx_hash"])?;
                }
            }
            Self::Balance(_) => {
                uint(&v["confirmed"])?;
                v["unconfirmed"].as_i64().ok_or(Error::Validation)?;
            }
            Self::ScriptSubscribe(_) => {
                status(v)?;
            }
            Self::ScriptUnsubscribe(_) => {
                v.as_bool().ok_or(Error::Validation)?;
            }
            Self::Transaction(expected) => {
                let text = v.as_str().ok_or(Error::Validation)?;
                let scratch = MemoryGuard::new_in(memory.budget());
                let tx = decode_transaction(text, &scratch)?;
                if tx.compute_txid() != *expected {
                    return Err(Error::Txid);
                }
            }
            Self::Merkle { txid, height, root } => {
                let (mut pos, nodes) = merkle_path(v, *height)?;
                let mut current = txid.to_byte_array();
                for node in nodes {
                    let mut sibling = <[u8; 32]>::from_hex(node.as_str().ok_or(Error::Merkle)?)
                        .map_err(|_| Error::Merkle)?;
                    sibling.reverse();
                    let mut engine = sha256d::Hash::engine();
                    let (left, right) = if pos & 1 == 0 {
                        (&current, &sibling)
                    } else {
                        (&sibling, &current)
                    };
                    engine.input(left);
                    engine.input(right);
                    current = sha256d::Hash::from_engine(engine).to_byte_array();
                    pos >>= 1;
                }
                if pos != 0 || current != root.to_byte_array() {
                    return Err(Error::Merkle);
                }
            }
            Self::UnverifiedMerklePath { height, .. } => {
                merkle_path(v, *height)?;
            }
            Self::Broadcast(expected) => {
                if txid(v)? != expected.compute_txid() {
                    return Err(Error::Txid);
                }
            }
            Self::EstimateFee { .. } | Self::RelayFee => {
                let fee = v
                    .as_f64()
                    .filter(|f| f.is_finite())
                    .ok_or(Error::Validation)?;
                if fee < 0.0 {
                    if matches!(self, Self::EstimateFee { .. }) {
                        return Ok(Class::FeeUnavailable);
                    }
                    return Err(Error::Validation);
                }
            }
            Self::MempoolInfo => {
                for field in ["mempoolminfee", "minrelaytxfee", "incrementalrelayfee"] {
                    v[field]
                        .as_f64()
                        .filter(|f| f.is_finite() && *f >= 0.0)
                        .ok_or(Error::Validation)?;
                }
            }
        }
        Ok(Class::Value)
    }
}
/// Bounded consensus decoding for host conversions after shared validation.
/// The reservation must outlive the returned transaction's consuming commit.
pub fn decode_transaction(text: &str, memory: &MemoryGuard) -> Result<Transaction, Error> {
    if text.len() > MAX_MESSAGE_BYTES || !memory.charge(text.len()) {
        return Err(Error::Limit);
    }
    let bytes = Vec::<u8>::from_hex(text).map_err(|_| Error::Validation)?;
    let required = crate::electrum::allocation::transaction_bound(&bytes)?;
    if !memory.charge(required) {
        return Err(Error::Limit);
    }
    deserialize(&bytes).map_err(|_| Error::Validation)
}
fn merkle_path(v: &Value, height: u32) -> Result<(u32, &[Value]), Error> {
    if u32val(&v["block_height"])? != height {
        return Err(Error::Merkle);
    }
    let pos = u32val(&v["pos"])?;
    let nodes = v["merkle"]
        .as_array()
        .filter(|a| a.len() <= 32)
        .ok_or(Error::Merkle)?;
    if nodes.len() < 32 && pos >> nodes.len() != 0 {
        return Err(Error::Merkle);
    }
    for node in nodes {
        <[u8; 32]>::from_hex(node.as_str().ok_or(Error::Merkle)?).map_err(|_| Error::Merkle)?;
    }
    Ok((pos, nodes))
}
fn uint(v: &Value) -> Result<u64, Error> {
    v.as_u64().ok_or(Error::Validation)
}
fn u32val(v: &Value) -> Result<u32, Error> {
    uint(v)?.try_into().map_err(|_| Error::Validation)
}
fn txid(v: &Value) -> Result<Txid, Error> {
    v.as_str()
        .ok_or(Error::Validation)?
        .parse()
        .map_err(|_| Error::Txid)
}
fn header(v: &Value) -> Result<Header, Error> {
    header_text(v.as_str().ok_or(Error::Validation)?)
}
fn header_text(text: &str) -> Result<Header, Error> {
    let bytes = <[u8; 80]>::from_hex(text).map_err(|_| Error::Validation)?;
    deserialize(&bytes).map_err(|_| Error::Validation)
}
pub(crate) fn status(v: &Value) -> Result<(), Error> {
    if !v.is_null() {
        <[u8; 32]>::from_hex(v.as_str().ok_or(Error::Validation)?)
            .map_err(|_| Error::Validation)?;
    }
    Ok(())
}
