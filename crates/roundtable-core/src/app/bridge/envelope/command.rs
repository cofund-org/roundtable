use super::*;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum Command {
    PreparePayment {
        recipient: String,
        amount_sat: Unsigned64,
        fee_rate_sat_per_vb: Unsigned64,
        endpoint: String,
    },
    PrepareReplacement {
        parent_txid: Label,
        recipient: String,
        amount_sat: Unsigned64,
        fee_rate_sat_per_vb: Unsigned64,
        endpoint: String,
    },
    Decline,
    Resume {
        endpoint: String,
        #[serde(deserialize_with = "required_option")]
        acknowledgement: Option<String>,
    },
    Approve {
        endpoint: String,
        #[serde(deserialize_with = "required_option")]
        acknowledgement: Option<String>,
    },
    Republish {
        txid: Label,
    },
}
impl Command {
    pub(super) fn needs_review(&self) -> bool {
        matches!(
            self,
            Self::Decline | Self::Resume { .. } | Self::Approve { .. }
        )
    }
    pub(super) fn validate(&self) -> Result<(), Error> {
        // Refuse unbounded host strings before cloning into the legacy value.
        let fields: [&str; 3] = match self {
            Self::PreparePayment {
                recipient,
                endpoint,
                ..
            } => [recipient, endpoint, ""],
            Self::PrepareReplacement {
                parent_txid,
                recipient,
                endpoint,
                ..
            } => [parent_txid.as_str(), recipient, endpoint],
            Self::Approve {
                endpoint,
                acknowledgement,
            }
            | Self::Resume {
                endpoint,
                acknowledgement,
            } => [endpoint, acknowledgement.as_deref().unwrap_or(""), ""],
            Self::Decline => ["", "", ""],
            Self::Republish { txid } => [txid.as_str(), "", ""],
        };
        if fields.iter().any(|v| v.len() > app::MAX_COMMAND_BYTES) {
            return Err(Error::Size);
        }
        // This is exactly the old native byte bound, not a new request digest.
        bounds::serialize_limit(&app::Command::from(self.clone()), app::MAX_COMMAND_BYTES)
            .map(|_| ())
    }
}
impl TryFrom<app::Command> for Command {
    type Error = Error;
    fn try_from(v: app::Command) -> Result<Self, Error> {
        Ok(match v {
            app::Command::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PreparePayment {
                recipient,
                amount_sat: Unsigned64::new(amount_sat),
                fee_rate_sat_per_vb: Unsigned64::new(fee_rate_sat_per_vb),
                endpoint,
            },
            app::Command::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PrepareReplacement {
                parent_txid: Label::new(parent_txid)?,
                recipient,
                amount_sat: Unsigned64::new(amount_sat),
                fee_rate_sat_per_vb: Unsigned64::new(fee_rate_sat_per_vb),
                endpoint,
            },
            app::Command::Decline => Self::Decline,
            app::Command::Resume {
                endpoint,
                acknowledgement,
            } => Self::Resume {
                endpoint,
                acknowledgement,
            },
            app::Command::Approve {
                endpoint,
                acknowledgement,
            } => Self::Approve {
                endpoint,
                acknowledgement,
            },
            app::Command::Republish { txid } => Self::Republish {
                txid: Label::new(txid)?,
            },
        })
    }
}
impl From<Command> for app::Command {
    fn from(v: Command) -> Self {
        match v {
            Command::PreparePayment {
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PreparePayment {
                recipient,
                amount_sat: amount_sat.get(),
                fee_rate_sat_per_vb: fee_rate_sat_per_vb.get(),
                endpoint,
            },
            Command::PrepareReplacement {
                parent_txid,
                recipient,
                amount_sat,
                fee_rate_sat_per_vb,
                endpoint,
            } => Self::PrepareReplacement {
                parent_txid: parent_txid.0,
                recipient,
                amount_sat: amount_sat.get(),
                fee_rate_sat_per_vb: fee_rate_sat_per_vb.get(),
                endpoint,
            },
            Command::Decline => Self::Decline,
            Command::Resume {
                endpoint,
                acknowledgement,
            } => Self::Resume {
                endpoint,
                acknowledgement,
            },
            Command::Approve {
                endpoint,
                acknowledgement,
            } => Self::Approve {
                endpoint,
                acknowledgement,
            },
            Command::Republish { txid } => Self::Republish { txid: txid.0 },
        }
    }
}
