//! Exact bounded deletion of disposable delivery projections. The native
//! adapter must prove protected absence before unlinking a header, and prove
//! absence of every link before deleting a slot. Neither grants private work.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeCleanupScope {
    Header { header: Id },
    Slot { slot: Id, event: Id },
}
impl NoticeCleanupScope {
    pub fn validate(self) -> Result<(), Error> {
        let valid = match self {
            Self::Header { header } => header != [0; 32],
            Self::Slot { slot, event } => slot != [0; 32] && event != [0; 32],
        };
        if valid {
            Ok(())
        } else {
            Err(Error::Binding)
        }
    }
    pub(super) fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::Header { header } => {
                out.push(0);
                out.extend(header);
            }
            Self::Slot { slot, event } => {
                out.push(1);
                out.extend(slot);
                out.extend(event);
            }
        }
    }
    pub(super) fn id(self) -> Id {
        let mut bytes = Vec::new();
        self.encode(&mut bytes);
        tagged(b"Roundtable/Tally/projection/notice-cleanup-scope", &bytes)
    }
    pub fn max_rows(self) -> usize {
        match self {
            Self::Header { .. } => 2,
            Self::Slot { .. } => 4,
        }
    }
    pub(super) fn allows(self, key: RowKey) -> bool {
        match self {
            Self::Header { .. } => key.table == Table::NoticeItem && key.id != [0; 32],
            Self::Slot { slot, event } => match key.table {
                Table::NoticeEvent | Table::NoticeReferences => key.id == slot,
                Table::Outbox | Table::OutboxAttempts => key.id == event,
                _ => false,
            },
        }
    }
}

/// Exact stored retry columns. The enclosing row key is the event ID. States
/// and reasons retain their original stable spellings, including old aliases.
pub struct OutboxAttemptValue<'a> {
    pub relay: u8,
    pub state: &'a str,
    pub deadline: u64,
    pub failures: u64,
    pub reason: Option<&'a str>,
}
impl Value {
    /// One bounded logical set containing all attempts for an event, in strict
    /// relay order. Empty sets are represented by absence, never a value.
    pub fn outbox_attempts(rows: &[OutboxAttemptValue<'_>]) -> Result<Self, Error> {
        if rows.is_empty() || rows.len() > 8 {
            return Err(Error::Bounds);
        }
        let mut bytes = vec![rows.len() as u8];
        let mut previous = None;
        for row in rows {
            if row.relay >= 8 || previous.is_some_and(|r| r >= row.relay) {
                return Err(Error::Binding);
            }
            if !matches!(
                row.state,
                "pending" | "in_flight" | "blocked" | "acknowledged"
            ) || row.reason.is_some_and(|r| {
                !matches!(
                    r,
                    "auth-required"
                        | "rate-limited"
                        | "banned"
                        | "error"
                        | "restricted"
                        | "invalid"
                        | "blocked"
                        | "other"
                )
            }) {
                return Err(Error::Binding);
            }
            previous = Some(row.relay);
            bytes.extend([row.relay, row.state.len() as u8]);
            bytes.extend(row.state.as_bytes());
            bytes.extend(row.deadline.to_be_bytes());
            bytes.extend(row.failures.to_be_bytes());
            bytes.push(u8::from(row.reason.is_some()));
            if let Some(reason) = row.reason {
                bytes.push(reason.len() as u8);
                bytes.extend(reason.as_bytes());
            }
        }
        Ok(Self {
            table: Table::OutboxAttempts,
            digest: tagged(b"Roundtable/Tally/projection/outbox-attempts", &bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn attempt() -> OutboxAttemptValue<'static> {
        OutboxAttemptValue {
            relay: 0,
            state: "pending",
            deadline: 17,
            failures: 2,
            reason: Some("rate-limited"),
        }
    }
    #[test]
    fn notice_cleanup_retry_digest_covers_every_column_and_stored_alias() {
        let original = Value::outbox_attempts(&[attempt()]).unwrap();
        for column in 0..6 {
            let mut row = attempt();
            match column {
                0 => row.relay = 1,
                1 => row.state = "blocked",
                2 => row.deadline += 1,
                3 => row.failures += 1,
                4 => row.reason = None,
                5 => row.reason = Some("banned"),
                _ => unreachable!(),
            }
            assert_ne!(Value::outbox_attempts(&[row]).unwrap(), original);
        }
        assert_eq!(Value::outbox_attempts(&[]), Err(Error::Bounds));
        assert_eq!(
            Value::outbox_attempts(&[attempt(), attempt()]),
            Err(Error::Binding)
        );
        let mut row = attempt();
        row.relay = 8;
        assert_eq!(Value::outbox_attempts(&[row]), Err(Error::Binding));
        let mut row = attempt();
        row.reason = Some("relay prose");
        assert_eq!(Value::outbox_attempts(&[row]), Err(Error::Binding));
    }
    #[test]
    fn notice_cleanup_scopes_bound_link_and_slot_deletions_independently() {
        let header = NoticeCleanupScope::Header { header: [1; 32] };
        let slot = NoticeCleanupScope::Slot {
            slot: [2; 32],
            event: [3; 32],
        };
        assert_ne!(header.id(), slot.id());
        let mut rows = Rows::new(Scope::NoticeCleanup(header)).unwrap();
        for id in [[4; 32], [5; 32]] {
            rows.insert(
                RowKey {
                    table: Table::NoticeItem,
                    id,
                },
                None,
            )
            .unwrap();
        }
        assert_eq!(
            rows.insert(
                RowKey {
                    table: Table::NoticeItem,
                    id: [6; 32]
                },
                None
            ),
            Err(Error::Bounds)
        );
        let mut rows = Rows::new(Scope::NoticeCleanup(slot)).unwrap();
        for (table, id) in [
            (Table::NoticeEvent, [2; 32]),
            (Table::NoticeReferences, [2; 32]),
            (Table::Outbox, [3; 32]),
            (Table::OutboxAttempts, [3; 32]),
        ] {
            rows.insert(RowKey { table, id }, None).unwrap();
        }
        let mut wrong = Rows::new(Scope::NoticeCleanup(slot)).unwrap();
        assert_eq!(
            wrong.insert(
                RowKey {
                    table: Table::Outbox,
                    id: [4; 32]
                },
                None
            ),
            Err(Error::Binding)
        );
        assert_eq!(
            NoticeCleanupScope::Header { header: [0; 32] }.validate(),
            Err(Error::Binding)
        );
    }
}
