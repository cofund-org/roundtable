//! Pinned State extension that transfers the budgeted JSON tree by ownership.
//! The generated upstream pending variants run a second serde Value conversion.
//! Using this public trait keeps State's request correlation without that extra
//! allocation. RPC error classification is retained by the owning dispatcher.
use electrum_streaming_client::{
    request::Custom, ErroredRequest, MethodAndParams, PendingRequest, Request, SatisfiedRequest,
};
use serde_json::Value;
pub(crate) struct Tracked(pub Custom);
impl PendingRequest for Tracked {
    fn to_method_and_params(&self) -> MethodAndParams {
        self.0.to_method_and_params()
    }
    fn satisfy(self, raw: Value) -> Result<Option<SatisfiedRequest>, serde_json::Error> {
        Ok(Some(SatisfiedRequest::Custom {
            req: self.0,
            resp: raw,
        }))
    }
    fn satisfy_error(self, _raw: Value) -> Option<ErroredRequest> {
        None
    }
}
