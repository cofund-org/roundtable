//! Exact bounded public SQL projection facts. Digests identify requested facts;
//! they do not authenticate a checkpoint, prove a commit or authorize signing.
use super::tally_evidence::{self, Intake, MAX_HEADS};
use crate::motion::{
    tally_codec::{tagged, Error, Id},
    tally_inventory::MAX_STATE,
};
use std::collections::BTreeMap;

mod proposer;
pub use proposer::{ProposerScope, RetainedArtifactValue};
mod cleanup;
mod notice;
pub use cleanup::{NoticeCleanupScope, OutboxAttemptValue};
pub use notice::{notice_slot, NoticeScope, OutboxValue};

pub const MAX_ROWS: usize = 2 * (MAX_HEADS + 2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Proposer(ProposerScope),
    Notice(NoticeScope),
    NoticeCleanup(NoticeCleanupScope),
    Session { policy: Id, owner: u8 },
    Inventory { policy: Id, owner: u8, proposer: u8 },
}
impl Scope {
    pub fn validate(self) -> Result<(), Error> {
        let (policy, owner) = match self {
            Self::Proposer(scope) => return scope.validate(),
            Self::Notice(scope) => return scope.validate(),
            Self::NoticeCleanup(scope) => return scope.validate(),
            Self::Session { policy, owner } => (policy, owner),
            Self::Inventory {
                policy,
                owner,
                proposer,
            } => {
                if proposer >= 20 || owner == proposer {
                    return Err(Error::Binding);
                }
                (policy, owner)
            }
        };
        if policy == [0; 32] || owner >= 20 {
            return Err(Error::Binding);
        }
        Ok(())
    }
    pub fn id(self) -> Result<Id, Error> {
        self.validate()?;
        Ok(match self {
            Self::Proposer(scope) => scope.id(),
            Self::Notice(scope) => scope.id(),
            Self::NoticeCleanup(scope) => scope.id(),
            Self::Session { policy, owner } => tally_evidence::scope(policy, owner),
            Self::Inventory {
                policy,
                owner,
                proposer,
            } => {
                let mut bytes = policy.to_vec();
                bytes.extend([owner, proposer]);
                tagged(b"Roundtable/Tally/peer-inventory", &bytes)
            }
        })
    }
    fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::Proposer(scope) => {
                out.push(4);
                scope.encode(out);
            }
            Self::NoticeCleanup(scope) => {
                out.push(3);
                scope.encode(out);
            }
            Self::Notice(scope) => {
                out.push(2);
                scope.encode(out);
            }
            Self::Session { policy, owner } => {
                out.push(0);
                out.extend(policy);
                out.push(owner);
            }
            Self::Inventory {
                policy,
                owner,
                proposer,
            } => {
                out.push(1);
                out.extend(policy);
                out.extend([owner, proposer]);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Table {
    SessionScope,
    SessionHead,
    Inventory,
    Charge,
    NoticeEvent,
    NoticeItem,
    Outbox,
    NoticeReferences,
    OutboxAttempts,
    RetainedArtifact,
    Delivery,
    Publication,
    DeliveryConsumption,
}
impl Table {
    fn tag(self) -> u8 {
        match self {
            Self::SessionScope => 0,
            Self::SessionHead => 1,
            Self::Inventory => 2,
            Self::Charge => 3,
            Self::NoticeEvent => 4,
            Self::NoticeItem => 5,
            Self::Outbox => 6,
            Self::NoticeReferences => 7,
            Self::OutboxAttempts => 8,
            Self::RetainedArtifact => 9,
            Self::Delivery => 10,
            Self::Publication => 11,
            Self::DeliveryConsumption => 12,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct RowKey {
    pub table: Table,
    pub id: Id,
}

/// An absent row is distinct from every present value, including an empty body.
/// Each constructor hashes the exact typed SQL columns in their existing domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Value {
    table: Table,
    digest: Id,
}
impl Value {
    pub fn session(policy: Id, owner: u8, incomplete: bool) -> Result<Self, Error> {
        Scope::Session { policy, owner }.validate()?;
        let mut bytes = policy.to_vec();
        bytes.extend([owner, u8::from(incomplete)]);
        Ok(Self {
            table: Table::SessionScope,
            digest: tagged(b"Roundtable/Tally/projection/session-row", &bytes),
        })
    }
    pub fn head(scope: Id, seal: &[u8]) -> Result<Self, Error> {
        if seal.is_empty() || seal.len() > crate::limits::MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        let mut bytes = scope.to_vec();
        bytes.extend((seal.len() as u32).to_be_bytes());
        bytes.extend(seal);
        Ok(Self {
            table: Table::SessionHead,
            digest: tagged(b"Roundtable/Tally/projection/head-row", &bytes),
        })
    }
    pub fn inventory(policy: Id, owner: u8, proposer: u8, body: &[u8]) -> Result<Self, Error> {
        Scope::Inventory {
            policy,
            owner,
            proposer,
        }
        .validate()?;
        if body.len() > MAX_STATE {
            return Err(Error::Bounds);
        }
        let mut bytes = policy.to_vec();
        bytes.extend([owner, proposer]);
        bytes.extend((body.len() as u32).to_be_bytes());
        bytes.extend(body);
        Ok(Self {
            table: Table::Inventory,
            digest: tagged(b"Roundtable/Tally/projection/inventory-row", &bytes),
        })
    }
    pub fn charge(owner: u8, bytes: u64) -> Result<Self, Error> {
        if owner >= 20 {
            return Err(Error::Bounds);
        }
        let mut value = vec![owner];
        value.extend(bytes.to_be_bytes());
        Ok(Self {
            table: Table::Charge,
            digest: tagged(b"Roundtable/Tally/projection/charge-row", &value),
        })
    }
}

#[derive(Clone)]
pub struct Rows {
    scope: Scope,
    entries: BTreeMap<RowKey, Option<Value>>,
}
impl Rows {
    pub fn new(scope: Scope) -> Result<Self, Error> {
        scope.validate()?;
        Ok(Self {
            scope,
            entries: BTreeMap::new(),
        })
    }
    pub fn scope(&self) -> Scope {
        self.scope
    }
    /// Initial capture must explicitly distinguish missing keys from duplicates.
    pub fn insert(&mut self, key: RowKey, value: Option<Value>) -> Result<(), Error> {
        if value.is_some_and(|v| v.table != key.table) {
            return Err(Error::Binding);
        }
        if self.entries.contains_key(&key) {
            return Err(Error::Binding);
        }
        if self.entries.len() == MAX_ROWS {
            return Err(Error::Bounds);
        }
        let allowed = match self.scope {
            Scope::Proposer(scope) => scope.allows(key),
            Scope::Notice(scope) => scope.allows(key),
            Scope::NoticeCleanup(scope) => scope.allows(key),
            Scope::Session { .. } => matches!(
                key.table,
                Table::SessionScope | Table::SessionHead | Table::Charge
            ),
            Scope::Inventory { .. } => matches!(key.table, Table::Inventory | Table::Charge),
        };
        if matches!(self.scope, Scope::Notice(_)) && self.entries.len() == 6 {
            return Err(Error::Bounds);
        }
        if let Scope::NoticeCleanup(scope) = self.scope {
            if self.entries.len() == scope.max_rows() {
                return Err(Error::Bounds);
            }
        }
        if !allowed {
            return Err(Error::Binding);
        }
        self.entries.insert(key, value);
        Ok(())
    }
    /// A candidate may change only an explicitly captured row, including an
    /// explicitly captured absence. New keys require a fresh native capture.
    pub fn replace(&mut self, key: RowKey, value: Option<Value>) -> Result<(), Error> {
        if value.is_some_and(|v| v.table != key.table) {
            return Err(Error::Binding);
        }
        *self.entries.get_mut(&key).ok_or(Error::Binding)? = value;
        Ok(())
    }
    /// Captured absence is distinct from an uncaptured key.
    pub fn value(&self, key: RowKey) -> Result<Option<Value>, Error> {
        self.entries.get(&key).copied().ok_or(Error::Binding)
    }
    pub fn keys(&self) -> impl Iterator<Item = RowKey> + '_ {
        self.entries.keys().copied()
    }
    pub fn digest(&self) -> Id {
        let mut bytes = vec![1];
        self.scope.encode(&mut bytes);
        bytes.extend((self.entries.len() as u16).to_be_bytes());
        for (key, value) in &self.entries {
            bytes.push(key.table.tag());
            bytes.extend(key.id);
            bytes.push(u8::from(value.is_some()));
            if let Some(value) = value {
                bytes.extend(value.digest);
            }
        }
        tagged(b"Roundtable/Tally/projection/rows", &bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mutation {
    NoChange,
    Transaction,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    scope: Scope,
    request: Id,
    before: Id,
    after: Id,
    outcome: Intake,
    mutation: Mutation,
}
impl Plan {
    /// Request bytes bind the exact authenticated input or validated cleanup scope.
    /// The caller still owns authentication, quotas and the opening-local guard.
    pub fn new(
        request: &[u8],
        before: &Rows,
        after: &Rows,
        outcome: Intake,
        mutation: Mutation,
    ) -> Result<Self, Error> {
        if request.is_empty() || request.len() > crate::limits::MAX_EVENT_BYTES {
            return Err(Error::Bounds);
        }
        if before.scope != after.scope || !before.keys().eq(after.keys()) {
            return Err(Error::Binding);
        }
        let (old, new) = (before.digest(), after.digest());
        if mutation == Mutation::NoChange && old != new {
            return Err(Error::Binding);
        }
        Ok(Self {
            scope: before.scope,
            request: tagged(b"Roundtable/Tally/projection/request", request),
            before: old,
            after: new,
            outcome,
            mutation,
        })
    }
    pub fn scope(self) -> Scope {
        self.scope
    }
    pub fn before(self) -> Id {
        self.before
    }
    pub fn after(self) -> Id {
        self.after
    }
    pub fn outcome(self) -> Intake {
        self.outcome
    }
    pub fn mutation(self) -> Mutation {
        self.mutation
    }
    pub fn digest(self) -> Id {
        let mut bytes = vec![1];
        self.scope.encode(&mut bytes);
        bytes.extend(self.request);
        bytes.extend(self.before);
        bytes.extend(self.after);
        bytes.push(match self.outcome {
            Intake::Added => 0,
            Intake::Duplicate => 1,
            Intake::Conflict => 2,
            Intake::Full => 3,
        });
        bytes.push(match self.mutation {
            Mutation::NoChange => 0,
            Mutation::Transaction => 1,
        });
        tagged(b"Roundtable/Tally/projection/plan", &bytes)
    }
}

/// Positive adapter evidence. Construct only after checking the original read
/// and either proving no mutation was requested or completing the transaction.
/// Readback after an uncertain commit is a different fact, not this receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fact {
    Unchanged(Plan),
    Committed(Plan),
}
impl Fact {
    pub fn plan(self) -> Plan {
        match self {
            Self::Unchanged(p) | Self::Committed(p) => p,
        }
    }
    pub fn validate(self) -> Result<(), Error> {
        match self {
            Self::Unchanged(p) if p.mutation == Mutation::NoChange && p.before == p.after => Ok(()),
            Self::Committed(p) if p.mutation == Mutation::Transaction => Ok(()),
            _ => Err(Error::Binding),
        }
    }
}

#[cfg(test)]
mod tests;
