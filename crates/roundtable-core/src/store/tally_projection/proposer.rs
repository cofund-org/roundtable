//! Exact public proposer-fragment rows, independent of a storage backend.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProposerScope {
    pub proposal: Id,
    pub execution: Id,
    pub txid: Id,
    pub logical: Id,
    pub event: Id,
    pub generation: u64,
}
impl ProposerScope {
    pub fn validate(self) -> Result<(), Error> {
        if [
            self.proposal,
            self.execution,
            self.txid,
            self.logical,
            self.event,
        ]
        .contains(&[0; 32])
            || self.generation == 0
        {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn keys(self) -> [RowKey; 5] {
        [
            RowKey {
                table: Table::RetainedArtifact,
                id: self.logical,
            },
            RowKey {
                table: Table::Delivery,
                id: self.event,
            },
            RowKey {
                table: Table::Outbox,
                id: self.event,
            },
            RowKey {
                table: Table::Publication,
                id: self.event,
            },
            RowKey {
                table: Table::DeliveryConsumption,
                id: self.event,
            },
        ]
    }
    pub(super) fn encode(self, bytes: &mut Vec<u8>) {
        for id in [
            self.proposal,
            self.execution,
            self.txid,
            self.logical,
            self.event,
        ] {
            bytes.extend(id);
        }
        bytes.extend(self.generation.to_be_bytes());
    }
    pub(super) fn id(self) -> Id {
        let mut bytes = Vec::new();
        self.encode(&mut bytes);
        tagged(b"Roundtable/Tally/projection/proposer-scope", &bytes)
    }
    pub(super) fn allows(self, key: RowKey) -> bool {
        self.keys().contains(&key)
    }
}

pub struct RetainedArtifactValue<'a> {
    pub author: Id,
    pub seal: &'a [u8],
    pub txid: Id,
    pub retained_at: u64,
    pub next_refresh_at: u64,
    pub refreshes: u64,
}
impl Value {
    pub fn retained_artifact(row: RetainedArtifactValue<'_>) -> Result<Self, Error> {
        if row.seal.is_empty() || row.seal.len() > 65536 {
            return Err(Error::Bounds);
        }
        let mut bytes = row.author.to_vec();
        bytes.extend((row.seal.len() as u32).to_be_bytes());
        bytes.extend(row.seal);
        bytes.extend(row.txid);
        for n in [row.retained_at, row.next_refresh_at, row.refreshes] {
            bytes.extend(n.to_be_bytes());
        }
        Ok(Self {
            table: Table::RetainedArtifact,
            digest: tagged(b"Roundtable/Tally/projection/retained-artifact", &bytes),
        })
    }
    pub fn delivery(logical: Id, accepted: u64) -> Self {
        let mut bytes = logical.to_vec();
        bytes.extend(accepted.to_be_bytes());
        Self {
            table: Table::Delivery,
            digest: tagged(b"Roundtable/Tally/projection/delivery", &bytes),
        }
    }
    pub fn publication(txid: Id, is_control: bool, retired: u64) -> Self {
        let mut bytes = txid.to_vec();
        bytes.push(u8::from(is_control));
        bytes.extend(retired.to_be_bytes());
        Self {
            table: Table::Publication,
            digest: tagged(b"Roundtable/Tally/projection/publication", &bytes),
        }
    }
    pub fn delivery_consumption(
        scope: Id,
        generation: u64,
        txid: Id,
        reserved_bytes: u64,
    ) -> Result<Self, Error> {
        if scope == [0; 32] || generation == 0 {
            return Err(Error::Binding);
        }
        let mut bytes = scope.to_vec();
        bytes.extend(generation.to_be_bytes());
        bytes.extend(txid);
        bytes.extend(reserved_bytes.to_be_bytes());
        Ok(Self {
            table: Table::DeliveryConsumption,
            digest: tagged(b"Roundtable/Tally/projection/delivery-consumption", &bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> ProposerScope {
        ProposerScope {
            proposal: [1; 32],
            execution: [2; 32],
            txid: [3; 32],
            logical: [4; 32],
            event: [5; 32],
            generation: 1,
        }
    }
    #[test]
    fn proposer_projection_exact_keys_and_scope_cannot_be_substituted() {
        let s = scope();
        let mut rows = Rows::new(Scope::Proposer(s)).unwrap();
        for k in s.keys() {
            rows.insert(k, None).unwrap();
        }
        let before = rows.digest();
        rows.replace(s.keys()[1], Some(Value::delivery(s.logical, 0)))
            .unwrap();
        assert_ne!(rows.digest(), before);
        let mut other = Rows::new(Scope::Proposer(s)).unwrap();
        assert_eq!(
            other.insert(
                RowKey {
                    table: Table::Outbox,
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
                    id: s.event
                },
                None
            ),
            Err(Error::Binding)
        );
        for field in 0..6 {
            let mut t = s;
            match field {
                0 => t.proposal = [9; 32],
                1 => t.execution = [9; 32],
                2 => t.txid = [9; 32],
                3 => t.logical = [9; 32],
                4 => t.event = [9; 32],
                _ => t.generation = 2,
            };
            assert_ne!(s.id(), t.id());
        }
        assert!(ProposerScope { generation: 0, ..s }.validate().is_err());
    }
    #[test]
    fn proposer_projection_retention_and_accounting_bind_every_column() {
        let row = || RetainedArtifactValue {
            author: [1; 32],
            seal: b"seal",
            txid: [2; 32],
            retained_at: 3,
            next_refresh_at: 4,
            refreshes: 0,
        };
        let original = Value::retained_artifact(row()).unwrap();
        for col in 0..6 {
            let mut r = row();
            match col {
                0 => r.author = [8; 32],
                1 => r.seal = b"other",
                2 => r.txid = [8; 32],
                3 => r.retained_at += 1,
                4 => r.next_refresh_at += 1,
                _ => r.refreshes += 1,
            };
            assert_ne!(Value::retained_artifact(r).unwrap(), original);
        }
        assert_ne!(Value::delivery([1; 32], 0), Value::delivery([1; 32], 1));
        assert_ne!(Value::delivery([1; 32], 0), Value::delivery([2; 32], 0));
        let p = Value::publication([1; 32], false, 0);
        for v in [
            Value::publication([2; 32], false, 0),
            Value::publication([1; 32], true, 0),
            Value::publication([1; 32], false, 1),
        ] {
            assert_ne!(p, v);
        }
        let c = Value::delivery_consumption([1; 32], 1, [2; 32], 100).unwrap();
        for (s, g, t, n) in [
            ([3; 32], 1, [2; 32], 100),
            ([1; 32], 2, [2; 32], 100),
            ([1; 32], 1, [3; 32], 100),
            ([1; 32], 1, [2; 32], 101),
        ] {
            assert_ne!(c, Value::delivery_consumption(s, g, t, n).unwrap());
        }
    }
}
