//! Bounded exact readback for one outgoing proposer fragment.
use super::*;
impl Ledger {
    pub(super) fn proposer_projection_value(
        &self,
        key: RowKey,
    ) -> Result<Option<Value>, LedgerError> {
        let db = &self.store.connection;
        match key.table {
            Table::RetainedArtifact => {
                let row=db.query_row("SELECT author,length(seal_json),seal_json,txid,retained_at,next_refresh_at,refreshes FROM retained_artifacts WHERE logical_id=?1",[key.id.as_slice()],|r|{
                    let len:usize=r.get(1)?;if len==0 || len>65536{return Err(rusqlite::Error::InvalidQuery);}
                    Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,u64>(4)?,r.get::<_,u64>(5)?,r.get::<_,u64>(6)?))
                }).optional()?;
                row.map(
                    |(author, seal, txid, retained_at, next_refresh_at, refreshes)| {
                        Value::retained_artifact(RetainedArtifactValue {
                            author: id(author)?,
                            seal: &seal,
                            txid: id(txid)?,
                            retained_at,
                            next_refresh_at,
                            refreshes,
                        })
                        .map_err(binding)
                    },
                )
                .transpose()
            }
            Table::Delivery => {
                let row = db
                    .query_row(
                        "SELECT logical,accepted FROM musig2_delivery WHERE event=?1",
                        [key.id.as_slice()],
                        |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u64>(1)?)),
                    )
                    .optional()?;
                row.map(|(logical, accepted)| Ok(Value::delivery(id(logical)?, accepted)))
                    .transpose()
            }
            Table::Publication => {
                let row=db.query_row("SELECT txid,is_control,retired FROM proposal_publications WHERE event_id=?1",[key.id.as_slice()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,bool>(1)?,r.get::<_,u64>(2)?))).optional()?;
                row.map(|(txid, control, retired)| {
                    Ok(Value::publication(id(txid)?, control, retired))
                })
                .transpose()
            }
            Table::DeliveryConsumption => {
                let row=db.query_row("SELECT scope,generation,txid,reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",[key.id.as_slice()],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,u64>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,u64>(3)?))).optional()?;
                row.map(|(scope, generation, txid, bytes)| {
                    Value::delivery_consumption(id(scope)?, generation, id(txid)?, bytes)
                        .map_err(binding)
                })
                .transpose()
            }
            _ => Err(LedgerError::ContextMismatch),
        }
    }
    pub(super) fn proposer_projection_rows(
        &self,
        scope: ProposerScope,
        tracked: &[RowKey],
    ) -> Result<Rows, LedgerError> {
        scope.validate().map_err(binding)?;
        let keys = scope.keys();
        if tracked.len() > keys.len() || tracked.iter().any(|key| !keys.contains(key)) {
            return Err(LedgerError::ContextMismatch);
        }
        let mut rows = Rows::new(Scope::Proposer(scope)).map_err(binding)?;
        for key in keys {
            let value = if key.table == Table::Outbox {
                self.notice_projection_value(Scope::Proposer(scope), key)?
            } else {
                self.proposer_projection_value(key)?
            };
            rows.insert(key, value).map_err(binding)?;
        }
        Ok(rows)
    }
}
