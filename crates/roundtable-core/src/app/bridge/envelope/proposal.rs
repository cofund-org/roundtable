//! Wire spelling for actual shared proposal requests; native validation and FFI
//! remain unchanged. Cursors are opaque bounded strings, not execution owners.
use crate::app::{bridge::required_option, local::ProposalQuery, observations::PageDirection};
use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
#[derive(Serialize, Deserialize)]
#[serde(remote = "ProposalQuery", deny_unknown_fields)]
pub(super) enum Query {
    Page {
        #[serde(deserialize_with = "required_option")]
        cursor: Option<String>,
        limit: u32,
    },
    Window {
        #[serde(deserialize_with = "required_option")]
        anchor: Option<String>,
        direction: PageDirection,
        limit: u32,
    },
    DismissedWindow {
        #[serde(deserialize_with = "required_option")]
        anchor: Option<String>,
        direction: PageDirection,
        limit: u32,
    },
    Detail {
        txid: String,
    },
    Overlaps {
        txid: String,
        #[serde(deserialize_with = "required_option")]
        cursor: Option<String>,
        limit: u32,
    },
}
