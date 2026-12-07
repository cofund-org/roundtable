//! Exact projection snapshots and positive native transaction facts. Reads and
//! writes use the original Ledger connection under its existing writer lease.
#[path = "tally_projection_store/cleanup.rs"]
mod cleanup;
#[path = "tally_projection_store/notice.rs"]
mod notice;
#[path = "tally_projection_store/proposer.rs"]
mod proposer;
use super::transaction::Transaction;
use super::*;
use roundtable_core::runtime::{effects, identity::ProjectionKey, projections};
use roundtable_core::store::tally_evidence::MAX_HEADS;
pub(super) use roundtable_core::store::tally_projection::{
    Fact, Mutation, NoticeCleanupScope, NoticeScope, OutboxAttemptValue, OutboxValue, Plan,
    ProposerScope, RetainedArtifactValue, RowKey, Rows, Scope, Table, Value,
};

pub(super) struct Prepared<T> {
    pub change: T,
    pub expected: Rows,
    pub plan: Plan,
}

/// Native observations of one attempted projection. No variant permits replay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "Durable outcomes remain Copy and allocation-free when recording commit or rollback disposition."
)]
pub enum ProjectionOutcome {
    /// Positive unchanged or committed fact after exact candidate validation.
    Fact(Fact),
    /// This invocation's mutation body did not run; it cannot be replayed.
    NotInvoked(LedgerError),
    /// The explicit rollback succeeded and no commit receipt exists.
    Aborted(LedgerError),
    /// Commit or rollback failed; explicit reopen and reconciliation are required.
    Indeterminate(LedgerError),
}

/// Retain this report until its original operation has accounted the outcome.
/// The readback is public-state evidence, not a retry or private signing permit.
#[must_use]
pub struct ProjectionReport {
    outcome: ProjectionOutcome,
    readback: Option<ReadbackRows>,
}
impl std::fmt::Debug for ProjectionReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjectionReport")
            .field("outcome", &self.outcome)
            .field("has_readback", &self.readback.is_some())
            .finish_non_exhaustive()
    }
}
impl ProjectionReport {
    pub(super) fn not_invoked(error: LedgerError) -> Self {
        Self {
            outcome: ProjectionOutcome::NotInvoked(error),
            readback: None,
        }
    }
    /// Storage disposition observed by the original native transaction adapter.
    pub fn outcome(&self) -> ProjectionOutcome {
        self.outcome
    }
    /// Bind retained readback to the exact host operation before sending or
    /// adopting its result. The host still validates live owner/scope/deadline.
    /// Binding failure returns the intact report; it never discards its duty.
    pub fn into_parts(
        self,
        key: ProjectionKey,
    ) -> Result<(ProjectionOutcome, Option<ProjectionReadback>), (LedgerError, Self)> {
        if self.readback.as_ref().is_some_and(|rows| {
            key.plan() != rows.plan || key.operation().scope().history() != rows.history
        }) {
            return Err((LedgerError::ContextMismatch, self));
        }
        let readback = self.readback.map(|rows| ProjectionReadback { key, rows });
        Ok((self.outcome, readback))
    }
    /// Existing synchronous callers preserve their exact domain/error surface.
    pub(super) fn into_result(self) -> Result<Fact, LedgerError> {
        match self.outcome {
            ProjectionOutcome::Fact(fact) => Ok(fact),
            ProjectionOutcome::NotInvoked(error)
            | ProjectionOutcome::Aborted(error)
            | ProjectionOutcome::Indeterminate(error) => Err(error),
        }
    }
}

/// Exact bounded keys retained before invocation, including deleted/absent rows.
struct ReadbackRows {
    history: [u8; 32],
    plan: Plan,
    expected: Rows,
}
/// Operation-bound readback after an uncertain result. May cross an explicit
/// same-history reopen, but holds no connection, lease or private authority.
pub struct ProjectionReadback {
    key: ProjectionKey,
    rows: ReadbackRows,
}
impl ProjectionReadback {
    pub(super) fn prepared<T>(
        prepared: &Prepared<T>,
        history: [u8; 32],
        key: ProjectionKey,
    ) -> Result<Self, LedgerError> {
        if key.plan() != prepared.plan
            || key.operation().scope().history() != history
            || prepared.expected.digest() != prepared.plan.after()
        {
            return Err(LedgerError::ContextMismatch);
        }
        Ok(Self {
            key,
            rows: ReadbackRows {
                history,
                plan: prepared.plan,
                expected: prepared.expected.clone(),
            },
        })
    }
    /// Exact original operation and row plan; never live signing authority.
    pub fn key(&self) -> ProjectionKey {
        self.key
    }
    /// Mismatch, missing rows and unreadable state are errors, never proof that
    /// a mutation did not run. A poisoned original must explicitly reopen first.
    pub fn observe(&self, ledger: &Ledger) -> Result<ProjectionObservation, LedgerError> {
        ledger.ensure_usable()?;
        if ledger.history_identity() != self.rows.history {
            return Err(LedgerError::ContextMismatch);
        }
        let keys = self.rows.expected.keys().collect::<Vec<_>>();
        let read =
            ledger.protocol_read(|ledger| ledger.projection_rows(self.rows.plan.scope(), &keys))?;
        let rows = read.current(ledger)?.digest();
        if rows != self.rows.plan.after() {
            return Err(LedgerError::StaleProposal);
        }
        Ok(ProjectionObservation {
            key: self.key,
            rows,
        })
    }
}

/// Observed exact resulting state, deliberately distinct from a commit receipt.
#[derive(Debug)]
pub struct ProjectionObservation {
    key: ProjectionKey,
    rows: [u8; 32],
}
impl ProjectionObservation {
    /// Resolves only the original bound duty and always ends live continuation.
    pub fn reconcile(&self, pending: &mut projections::Pending) -> Result<(), effects::Error> {
        pending.reconciled(self.key, self.rows)
    }
}
fn binding(_: crate::motion::tally_codec::Error) -> LedgerError {
    LedgerError::ContextMismatch
}
fn id(bytes: Vec<u8>) -> Result<[u8; 32], LedgerError> {
    bytes.try_into().map_err(|_| LedgerError::ContextMismatch)
}

impl Ledger {
    fn projection_value(&self, scope: Scope, key: RowKey) -> Result<Option<Value>, LedgerError> {
        let connection = &self.store.connection;
        match key.table {
            Table::RetainedArtifact
            | Table::Delivery
            | Table::Publication
            | Table::DeliveryConsumption => self.proposer_projection_value(key),
            Table::OutboxAttempts => self.notice_attempt_value(key.id),
            Table::NoticeReferences => Err(LedgerError::ContextMismatch),
            Table::NoticeEvent | Table::NoticeItem | Table::Outbox => {
                self.notice_projection_value(scope, key)
            }
            Table::SessionScope => {
                let row = connection.query_row("SELECT policy,owner,incomplete FROM tally_session_evidence_scopes WHERE id=?1", [key.id.as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u8>(1)?, r.get::<_, bool>(2)?)))
                    .optional()?;
                row.map(|(policy, owner, incomplete)| {
                    Value::session(id(policy)?, owner, incomplete).map_err(binding)
                })
                .transpose()
            }
            Table::SessionHead => {
                let row = connection.query_row("SELECT scope,length(seal),seal FROM tally_session_evidence_heads WHERE id=?1", [key.id.as_slice()], |r| {
                    let length: usize = r.get(1)?;
                    if length > crate::socket::event::MAX_EVENT_BYTES { return Err(rusqlite::Error::InvalidQuery); }
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(2)?))
                }).optional()?;
                row.map(|(scope, seal)| Value::head(id(scope)?, &seal).map_err(binding))
                    .transpose()
            }
            Table::Inventory => {
                let row = connection.query_row("SELECT policy,owner,proposer,length(body),body FROM tally_peer_inventory WHERE id=?1", [key.id.as_slice()], |r| {
                    let length: usize = r.get(3)?;
                    if length > crate::motion::tally_inventory::MAX_STATE { return Err(rusqlite::Error::InvalidQuery); }
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, u8>(1)?, r.get::<_, u8>(2)?, r.get::<_, Vec<u8>>(4)?))
                }).optional()?;
                row.map(|(policy, owner, proposer, body)| {
                    Value::inventory(id(policy)?, owner, proposer, &body).map_err(binding)
                })
                .transpose()
            }
            Table::Charge => {
                let row = connection
                    .query_row(
                        "SELECT owner,bytes FROM peer_sql_charges WHERE id=?1",
                        [key.id.as_slice()],
                        |r| Ok((r.get::<_, u8>(0)?, r.get::<_, u64>(1)?)),
                    )
                    .optional()?;
                row.map(|(owner, bytes)| Value::charge(owner, bytes).map_err(binding))
                    .transpose()
            }
        }
    }

    /// Include the complete current scope and all previously tracked head keys,
    /// so a removed row remains an explicit absence and an extra row cannot be
    /// hidden by checking only a surviving subset. No protocol revision is read
    /// here: this also runs inside the transaction before its commit boundary.
    pub(super) fn projection_rows(
        &self,
        scope: Scope,
        tracked: &[RowKey],
    ) -> Result<Rows, LedgerError> {
        let sid = scope.id().map_err(binding)?;
        let mut keys = BTreeSet::new();
        match scope {
            Scope::Proposer(proposer) => return self.proposer_projection_rows(proposer, tracked),
            Scope::Notice(notice) => return self.notice_projection_rows(notice, tracked),
            Scope::NoticeCleanup(cleanup) => return self.notice_cleanup_rows(cleanup, tracked),
            Scope::Session { .. } => {
                keys.insert(RowKey {
                    table: Table::SessionScope,
                    id: sid,
                });
                keys.insert(RowKey {
                    table: Table::Charge,
                    id: sid,
                });
                let mut query = self.store.connection.prepare("SELECT id FROM tally_session_evidence_heads WHERE scope=?1 ORDER BY id LIMIT ?2")?;
                let current = query
                    .query_map(rusqlite::params![sid.as_slice(), MAX_HEADS + 1], |r| {
                        r.get::<_, Vec<u8>>(0)
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                if current.len() > MAX_HEADS {
                    return Err(LedgerError::ContextMismatch);
                }
                let mut heads = tracked
                    .iter()
                    .filter(|k| k.table == Table::SessionHead)
                    .map(|k| k.id)
                    .collect::<BTreeSet<_>>();
                for value in current {
                    heads.insert(id(value)?);
                }
                if heads.len() > MAX_HEADS + 1 {
                    return Err(LedgerError::ContextMismatch);
                }
                for id in heads {
                    keys.insert(RowKey {
                        table: Table::SessionHead,
                        id,
                    });
                    keys.insert(RowKey {
                        table: Table::Charge,
                        id,
                    });
                }
            }
            Scope::Inventory { .. } => {
                keys.insert(RowKey {
                    table: Table::Inventory,
                    id: sid,
                });
                keys.insert(RowKey {
                    table: Table::Charge,
                    id: sid,
                });
            }
        }
        let mut rows = Rows::new(scope).map_err(binding)?;
        for key in keys {
            rows.insert(key, self.projection_value(scope, key)?)
                .map_err(binding)?;
        }
        Ok(rows)
    }

    pub(super) fn complete_projection<T>(
        &self,
        prepared: Prepared<T>,
        apply: impl FnOnce(&rusqlite::Transaction<'_>, T) -> Result<(), LedgerError>,
    ) -> ProjectionReport {
        let plan = prepared.plan;
        let readback = ReadbackRows {
            history: self.history_identity(),
            plan,
            expected: prepared.expected,
        };
        if plan.mutation() == Mutation::NoChange {
            return ProjectionReport {
                outcome: ProjectionOutcome::Fact(Fact::Unchanged(plan)),
                readback: Some(readback),
            };
        }
        let keys = readback.expected.keys().collect::<Vec<_>>();
        let outcome = match self.transaction_report(|tx| {
            apply(tx, prepared.change)?;
            if self.projection_rows(plan.scope(), &keys)?.digest() != plan.after() {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(())
        }) {
            Transaction::Committed(()) => ProjectionOutcome::Fact(Fact::Committed(plan)),
            Transaction::NotInvoked(error) => ProjectionOutcome::NotInvoked(error),
            Transaction::Aborted(error) => ProjectionOutcome::Aborted(error),
            Transaction::Indeterminate(error) => ProjectionOutcome::Indeterminate(error),
        };
        ProjectionReport {
            outcome,
            readback: Some(readback),
        }
    }
}
