//! Diagnostic metadata retains neither a journal nor an export capability.
use super::{Error, Label, Unsigned64};
#[cfg(test)]
use super::{Request, RequestBody, Response, ResponseBody};
use crate::app::bridge::{optional_u64, required_option};
use crate::app::diagnostic::{transfer, Capture, Category, Level, Query};
#[cfg(test)]
use crate::app::diagnostic::Page;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DiagnosticAction {
    Query {
        #[serde(with = "QueryWire")]
        query: Query,
    },
    Capture {
        level: Level,
        #[serde(deserialize_with = "required_option")]
        table_context: Option<String>,
        categories: Vec<Category>,
    },
    Export {
        #[serde(with = "QueryWire")]
        query: Query,
    },
    Flush {
        timeout_ms: u32,
    },
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum DiagnosticResult {
    /// Declaration only. A complete matching transfer must precede delivery.
    PageFrames { transfer: Label, frame_count: u32 },
    Capture {
        #[serde(with = "transfer::CaptureWire")]
        capture: Capture,
    },
    /// The original host owns files and cleanup; counts cannot retrieve them.
    Export {
        record_count: Unsigned64,
        high_water: Unsigned64,
    },
    /// Diagnostic flush only, never wallet durability or a surviving witness.
    Flushed { completed: bool },
}
#[derive(Serialize, Deserialize)]
#[serde(remote = "Query", deny_unknown_fields)]
struct QueryWire {
    categories: Vec<Category>,
    #[serde(deserialize_with = "required_option")]
    minimum_level: Option<Level>,
    #[serde(deserialize_with = "required_option")]
    table_context: Option<String>,
    #[serde(deserialize_with = "required_option")]
    endpoint: Option<String>,
    #[serde(deserialize_with = "required_option")]
    search: Option<String>,
    #[serde(deserialize_with = "required_option")]
    operation_id: Option<String>,
    #[serde(deserialize_with = "required_option")]
    txid: Option<String>,
    #[serde(deserialize_with = "required_option")]
    scheme: Option<String>,
    #[serde(deserialize_with = "required_option")]
    run_id: Option<String>,
    #[serde(with = "optional_u64")]
    since_unix_ms: Option<u64>,
    #[serde(with = "optional_u64")]
    until_unix_ms: Option<u64>,
    #[serde(with = "optional_u64")]
    before: Option<u64>,
    #[serde(with = "optional_u64")]
    after: Option<u64>,
    limit: u32,
}
// A receiver allows nonempty facet frames of fewer than 64 items, so the
// declaration bound accounts for one facet per frame, not only Sender's packing.
pub const MAX_PAGE_FRAMES: u32 = (2 + transfer::MAX_ENTRIES + 2 * transfer::MAX_FACETS) as u32;
impl DiagnosticAction {
    pub(super) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::Query { query } | Self::Export { query } => {
                if !(1..=100).contains(&query.limit)
                    || (query.before.is_some() && query.after.is_some())
                {
                    return Err(Error::Malformed);
                }
                if matches!(self, Self::Export { .. })
                    && (query.before.is_some() || query.after.is_some())
                {
                    return Err(Error::Malformed);
                }
            }
            Self::Capture {
                level, categories, ..
            } => {
                if !matches!(level, Level::Info | Level::Debug | Level::Trace) {
                    return Err(Error::Malformed);
                }
                if categories.len() > 8 {
                    return Err(Error::Size);
                }
            }
            Self::Flush { timeout_ms } if *timeout_ms > 2000 => return Err(Error::Malformed),
            _ => {}
        }
        Ok(())
    }
    pub(super) fn matches(&self, result: &DiagnosticResult, digest: &Label) -> bool {
        match (self, result) {
            (Self::Query { .. }, DiagnosticResult::PageFrames { transfer, .. }) => {
                transfer == digest
            }
            // Native Info resets scope; Debug/Trace clean the table and set expiry.
            (Self::Capture { level, .. }, DiagnosticResult::Capture { capture }) => {
                *level == capture.level
            }
            (Self::Export { .. }, DiagnosticResult::Export { .. }) => true,
            (Self::Flush { .. }, DiagnosticResult::Flushed { .. }) => true,
            _ => false,
        }
    }
}
impl DiagnosticResult {
    pub(super) fn validate(&self) -> Result<(), Error> {
        match self {
            Self::PageFrames { frame_count, .. }
                if !(2..=MAX_PAGE_FRAMES).contains(frame_count) =>
            {
                Err(Error::Size)
            }
            Self::Capture { capture } => {
                if !matches!(capture.level, Level::Info | Level::Debug | Level::Trace) {
                    return Err(Error::Malformed);
                }
                if capture.categories.len() > 8 {
                    return Err(Error::Size);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Volatile assembly for one original query. No partial page or marker-only page
/// can escape. Hosts still enforce the original caller, owner and drain duty.
#[cfg(test)]
pub struct DiagnosticPageDelivery {
    request: Request,
    receiver: Option<transfer::Receiver>,
    page: Option<Page>,
    frames: u32,
    failed: bool,
}
#[cfg(test)]
impl DiagnosticPageDelivery {
    pub fn new(request: Request) -> Result<Self, Error> {
        request.encode()?;
        if !matches!(
            request.body,
            RequestBody::Diagnostic {
                action: DiagnosticAction::Query { .. },
                ..
            }
        ) {
            return Err(Error::Correlation);
        }
        let receiver = transfer::Receiver::new(request.correlation_digest()?);
        Ok(Self {
            request,
            receiver: Some(receiver),
            page: None,
            frames: 0,
            failed: false,
        })
    }
    /// True denotes complete assembly, not permission to deliver the page.
    pub fn accept_frame(&mut self, bytes: &[u8]) -> Result<bool, Error> {
        if self.failed {
            return Err(Error::Consumed);
        }
        let result = (|| {
            if self.page.is_some() || self.frames >= MAX_PAGE_FRAMES {
                return Err(Error::Consumed);
            }
            self.page = self
                .receiver
                .as_mut()
                .ok_or(Error::Consumed)?
                .accept(bytes)?;
            self.frames += 1;
            Ok(self.page.is_some())
        })();
        if result.is_err() {
            self.failed = true;
            self.page = None;
            self.receiver = None;
        }
        result
    }
    /// Consumes even on failure. A serialized response cannot recreate assembly.
    pub fn finish(mut self, response: &Response) -> Result<Page, Error> {
        if self.failed {
            return Err(Error::Consumed);
        }
        response.encode()?;
        response.matches(&self.request)?;
        match &response.body {
            ResponseBody::Diagnostic(DiagnosticResult::PageFrames { frame_count, .. })
                if *frame_count == self.frames =>
            {
                self.page.take().ok_or(Error::Correlation)
            }
            _ => Err(Error::Correlation),
        }
    }
}

#[cfg(test)]
mod tests;
