//! Exact ordinary-table retirement delivery rows. No relay receipt or permission
//! is implied by a queued row, and no storage backend is selected here.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoticeScope {
    pub header: Id,
    pub activation: Id,
    pub retirement: Id,
    pub routes: Id,
}
impl NoticeScope {
    pub fn validate(self) -> Result<(), Error> {
        if [self.header, self.activation, self.retirement, self.routes].contains(&[0; 32])
            || self.activation == self.retirement
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn proofs(self) -> [Id; 2] {
        [self.activation, self.retirement]
    }
    pub fn slots(self) -> [Id; 2] {
        self.proofs().map(|p| notice_slot(p, self.routes))
    }
    pub(super) fn id(self) -> Id {
        let mut bytes = Vec::new();
        self.encode(&mut bytes);
        tagged(b"Roundtable/Tally/projection/notice-scope", &bytes)
    }
    pub(super) fn encode(self, bytes: &mut Vec<u8>) {
        bytes.extend(self.header);
        bytes.extend(self.activation);
        bytes.extend(self.retirement);
        bytes.extend(self.routes);
    }
    pub(super) fn allows(self, key: RowKey) -> bool {
        match key.table {
            Table::NoticeItem => self.proofs().contains(&key.id),
            Table::NoticeEvent => self.slots().contains(&key.id),
            Table::Outbox => key.id != [0; 32],
            _ => false,
        }
    }
}
/// Existing slot identity; extracting it does not change persistent SQL keys.
pub fn notice_slot(checkpoint: Id, routes: Id) -> Id {
    let mut bytes = checkpoint.to_vec();
    bytes.extend(routes);
    tagged(b"Roundtable/Tally/retirement-delivery", &bytes)
}

/// Every outbox column, including retry/accounting state. The primary event ID
/// belongs to RowKey. A digest of only the event body would miss route or state
/// replacement after an uncertain commit.
pub struct OutboxValue<'a> {
    pub txid: Option<Id>,
    pub body: &'a [u8],
    pub routes: Id,
    pub relay_ok_mask: u64,
    pub size_class: u64,
    pub created_at: u64,
    pub remints: u64,
}
impl Value {
    pub fn notice_event(
        checkpoint: Id,
        event: Id,
        body: &[u8],
        routes: Id,
        accepted: bool,
    ) -> Result<Self, Error> {
        if body.is_empty() || body.len() > crate::limits::MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        let mut bytes = checkpoint.to_vec();
        bytes.extend(event);
        bytes.extend((body.len() as u32).to_be_bytes());
        bytes.extend(body);
        bytes.extend(routes);
        bytes.push(u8::from(accepted));
        Ok(Self {
            table: Table::NoticeEvent,
            digest: tagged(b"Roundtable/Tally/projection/notice-event", &bytes),
        })
    }
    pub fn notice_item(header: Id, slot: Id) -> Self {
        let mut bytes = header.to_vec();
        bytes.extend(slot);
        Self {
            table: Table::NoticeItem,
            digest: tagged(b"Roundtable/Tally/projection/notice-item", &bytes),
        }
    }
    pub fn outbox(row: OutboxValue<'_>) -> Result<Self, Error> {
        if row.body.is_empty() || row.body.len() > crate::limits::MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        let mut bytes = vec![u8::from(row.txid.is_some())];
        if let Some(txid) = row.txid {
            bytes.extend(txid);
        }
        bytes.extend((row.body.len() as u32).to_be_bytes());
        bytes.extend(row.body);
        bytes.extend(row.routes);
        for value in [
            row.relay_ok_mask,
            row.size_class,
            row.created_at,
            row.remints,
        ] {
            bytes.extend(value.to_be_bytes());
        }
        Ok(Self {
            table: Table::Outbox,
            digest: tagged(b"Roundtable/Tally/projection/outbox", &bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> NoticeScope {
        NoticeScope {
            header: [1; 32],
            activation: [2; 32],
            retirement: [3; 32],
            routes: [4; 32],
        }
    }
    fn outbox() -> OutboxValue<'static> {
        OutboxValue {
            txid: None,
            body: b"event",
            routes: [4; 32],
            relay_ok_mask: 0,
            size_class: 5,
            created_at: 100,
            remints: 0,
        }
    }
    #[test]
    fn notice_projection_outbox_binds_every_column() {
        let original = Value::outbox(outbox()).unwrap();
        for column in 0..8 {
            let mut row = outbox();
            match column {
                0 => row.txid = Some([5; 32]),
                1 => row.body = b"another event",
                2 => row.routes = [6; 32],
                3 => row.relay_ok_mask = 1,
                4 => row.size_class += 1,
                5 => row.created_at += 1,
                6 => row.remints += 1,
                7 => row.created_at = u64::MAX,
                _ => unreachable!(),
            }
            assert_ne!(Value::outbox(row).unwrap(), original, "column {column}");
        }
        assert_eq!(
            Value::outbox(OutboxValue {
                body: &[],
                ..outbox()
            }),
            Err(Error::Bounds)
        );
        let large = vec![0; crate::limits::MAX_EVENT_BYTES + 1];
        assert_eq!(
            Value::outbox(OutboxValue {
                body: &large,
                ..outbox()
            }),
            Err(Error::Bounds)
        );
    }
    #[test]
    fn notice_projection_six_rows_bound_routes_links_receipts_and_absence() {
        let scope = scope();
        let mut rows = Rows::new(Scope::Notice(scope)).unwrap();
        for (checkpoint, slot) in scope.proofs().into_iter().zip(scope.slots()) {
            rows.insert(
                RowKey {
                    table: Table::NoticeItem,
                    id: checkpoint,
                },
                Some(Value::notice_item(scope.header, slot)),
            )
            .unwrap();
            rows.insert(
                RowKey {
                    table: Table::NoticeEvent,
                    id: slot,
                },
                Some(
                    Value::notice_event(checkpoint, [7; 32], b"event", scope.routes, false)
                        .unwrap(),
                ),
            )
            .unwrap();
        }
        for id in [[7; 32], [8; 32]] {
            rows.insert(
                RowKey {
                    table: Table::Outbox,
                    id,
                },
                None,
            )
            .unwrap();
        }
        assert_eq!(
            rows.insert(
                RowKey {
                    table: Table::Outbox,
                    id: [9; 32]
                },
                None
            ),
            Err(Error::Bounds)
        );
        let key = RowKey {
            table: Table::NoticeEvent,
            id: scope.slots()[0],
        };
        let mut accepted = rows.clone();
        accepted
            .replace(
                key,
                Some(
                    Value::notice_event(scope.activation, [7; 32], b"event", scope.routes, true)
                        .unwrap(),
                ),
            )
            .unwrap();
        assert_ne!(rows.digest(), accepted.digest());
        let mut present = rows.clone();
        present
            .replace(
                RowKey {
                    table: Table::Outbox,
                    id: [7; 32],
                },
                Some(Value::outbox(outbox()).unwrap()),
            )
            .unwrap();
        assert_ne!(rows.digest(), present.digest());
        let mut other = Rows::new(Scope::Notice(scope)).unwrap();
        assert_eq!(
            other.insert(
                RowKey {
                    table: Table::NoticeItem,
                    id: [99; 32]
                },
                None
            ),
            Err(Error::Binding)
        );
        assert_eq!(
            other.insert(
                RowKey {
                    table: Table::Charge,
                    id: [99; 32]
                },
                None
            ),
            Err(Error::Binding)
        );
        let changed = NoticeScope {
            routes: [9; 32],
            ..scope
        };
        assert_ne!(
            Scope::Notice(scope).id().unwrap(),
            Scope::Notice(changed).id().unwrap()
        );
        assert_ne!(scope.slots(), changed.slots());
        assert!(NoticeScope {
            retirement: scope.activation,
            ..scope
        }
        .validate()
        .is_err());
    }
}
