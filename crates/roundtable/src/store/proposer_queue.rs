//! One exact outgoing fragment transaction on the original Ledger.
use super::tally_projection_store::{
    Mutation, OutboxValue, Plan, Prepared, ProposerScope, RetainedArtifactValue, Scope, Value,
};
use super::*;
use crate::motion::tally_codec::tagged;
use local_delivery_consumption::DeliverySqlPlan;
use roundtable_core::{
    runtime::{identity::ProjectionKey, time::Deadline},
    store::tally_evidence::Intake,
};
use rusqlite::params;

#[derive(Clone)]
pub(crate) struct Input {
    pub(crate) has_following_fragment: bool,
    pub(crate) proposal: [u8; 32],
    pub(crate) generation: u64,
    pub(crate) artifact: RetainedArtifact,
    pub(crate) event: [u8; 32],
    pub(crate) body: Vec<u8>,
    pub(crate) routes: [u8; 32],
    pub(crate) size_class: u32,
    pub(crate) created_at: u64,
    pub(crate) retained_at: u64,
}
impl Input {
    fn row(&self) -> OutboxRow<'_> {
        OutboxRow {
            event_id: &self.event,
            event_json: &self.body,
            relay_list_hash: &self.routes,
            size_class: self.size_class,
            created_at: self.created_at,
        }
    }
}
struct Change {
    input: Input,
    scope: ProposerScope,
    new: [bool; 5],
    next_refresh: u64,
    credit: DeliverySqlPlan,
}
pub(crate) struct Write(protocol_read::Read<Prepared<Change>>);
impl Write {
    pub(crate) fn plan(&self, ledger: &Ledger) -> Result<Plan, LedgerError> {
        Ok(self.0.current(ledger)?.plan)
    }
    pub(crate) fn bind(
        self,
        ledger: &Ledger,
        key: ProjectionKey,
        deadline: Deadline,
    ) -> Result<(ProjectionTask, ProjectionFlight), LedgerError> {
        let readback =
            ProjectionReadback::prepared(self.0.current(ledger)?, ledger.history_identity(), key)?;
        Ok(projection_task::bind(
            projection_task::Write::Proposer(self),
            readback,
            deadline,
        ))
    }
}
fn bad() -> LedgerError {
    LedgerError::ContextMismatch
}
fn binding(_: crate::motion::tally_codec::Error) -> LedgerError {
    bad()
}
fn id(bytes: Vec<u8>) -> Result<[u8; 32], LedgerError> {
    bytes.try_into().map_err(|_| bad())
}
impl Ledger {
    pub(crate) fn prepare_proposer_queue(&self, input: Input) -> Result<Write, LedgerError> {
        if input.body.is_empty()
            || input.body.len() > crate::socket::event::MAX_EVENT_BYTES
            || input.artifact.seal_json.is_empty()
            || input.artifact.seal_json.len() > 65536
            || input.created_at > i64::MAX as u64
            || input.retained_at > i64::MAX as u64
        {
            return Err(bad());
        }
        self.check_durable()?;
        Ok(Write(self.protocol_read(move |ledger| {
            ledger.proposer_queue_prepared(input)
        })?))
    }
    fn proposer_queue_prepared(&self, input: Input) -> Result<Prepared<Change>, LedgerError> {
        let p = self.fixed_proposer(input.proposal)?;
        self.fixed_check_proposer(&p)?;
        let a = &input.artifact;
        let txid = Txid::from_byte_array(p.txid);
        let life = self.proposal_lifecycle(&txid)?.ok_or_else(bad)?;
        if p.released.is_none()
            || a.txid != txid
            || life.generation != input.generation
            || !life.permits_dispatch()
            || life.chain_suppressed
        {
            return Err(LedgerError::ProposalClosed);
        }
        if !self.musig2_chain_fresh(&txid) {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally proposer queue refused: stage=prepare reason=chain");
            }
            return Err(LedgerError::StaleProposal);
        }
        let originals = self.fixed_read(p.originals.as_ref().ok_or_else(bad)?)?;
        if !crate::table::fixed_proposing::decode_originals(&originals)
            .map_err(|_| bad())?
            .contains(&a.seal_json)
        {
            return Err(bad());
        }
        let scope = ProposerScope {
            proposal: p.id,
            execution: p.plan.execution,
            txid: p.txid,
            logical: a.logical_id,
            event: input.event,
            generation: life.generation,
        };
        scope.validate().map_err(binding)?;
        let keys = scope.keys();
        let before = self.projection_rows(Scope::Proposer(scope), &[])?;
        let mut after = before.clone();
        let mut new = [false; 5];
        for (i, k) in keys.iter().enumerate() {
            new[i] = before.value(*k).map_err(binding)?.is_none();
        }
        let db = &self.store.connection;
        let next_refresh = input
            .retained_at
            .saturating_add(crate::table::republication::delay(
                &self.refresh_publisher,
                &a.logical_id,
                false,
            ));
        if next_refresh > i64::MAX as u64 {
            return Err(bad());
        }
        let desired_retained = Value::retained_artifact(RetainedArtifactValue {
            author: a.author.serialize(),
            seal: &a.seal_json,
            txid: p.txid,
            retained_at: input.retained_at,
            next_refresh_at: next_refresh,
            refreshes: 0,
        })
        .map_err(binding)?;
        if new[0] {
            after
                .replace(keys[0], Some(desired_retained))
                .map_err(binding)?;
        } else {
            // Preserve existing refresh accounting, but never accept an ID collision.
            let held: (Vec<u8>, Vec<u8>, Vec<u8>) = db
                .query_row(
                    "SELECT author,seal_json,txid FROM retained_artifacts WHERE logical_id=?1",
                    [a.logical_id.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?;
            if held.0 != a.author.serialize() || held.1 != a.seal_json || held.2 != p.txid {
                return Err(bad());
            }
        }
        if new[1] {
            after
                .replace(keys[1], Some(Value::delivery(a.logical_id, 0)))
                .map_err(binding)?;
        } else {
            let held: Vec<u8> = db
                .query_row(
                    "SELECT logical FROM musig2_delivery WHERE event=?1",
                    [input.event.as_slice()],
                    |r| r.get(0),
                )?;
            if held != a.logical_id {
                return Err(bad());
            }
        }
        let desired_outbox = Value::outbox(OutboxValue {
            txid: Some(p.txid),
            body: &input.body,
            routes: input.routes,
            relay_ok_mask: 0,
            size_class: input.size_class.into(),
            created_at: input.created_at,
            remints: 0,
        })
        .map_err(binding)?;
        if new[2] {
            after
                .replace(keys[2], Some(desired_outbox))
                .map_err(binding)?;
        } else {
            let held:(Option<Vec<u8>>,Vec<u8>,Vec<u8>,u64,u64)=db.query_row("SELECT txid,event_json,relay_list_hash,size_class,created_at FROM outbox WHERE event_id=?1",[input.event.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
            if held.0.as_deref() != Some(p.txid.as_slice())
                || held.1 != input.body
                || held.2 != input.routes
                || held.3 != u64::from(input.size_class)
                || held.4 != input.created_at
            {
                return Err(bad());
            }
        }
        let publication = Value::publication(p.txid, false, 0);
        if new[3] {
            after.replace(keys[3], Some(publication)).map_err(binding)?;
        } else if before.value(keys[3]).map_err(binding)? != Some(publication) {
            return Err(bad());
        }
        let row = input.row();
        let mut credit = self.preflight_delivery_sql(
            &txid,
            input.event,
            (input.body.len() + a.seal_json.len() + 8192) as u64,
            Some(p.plan.execution),
        )?;
        if new[4] {
            if credit.scope != Some(p.plan.execution)
                || credit.generation != 1
                || credit.reserved_bytes == 0
            {
                return Err(LedgerError::Capacity);
            }
            after
                .replace(
                    keys[4],
                    Some(
                        Value::delivery_consumption(
                            p.plan.execution,
                            1,
                            p.txid,
                            credit.reserved_bytes,
                        )
                        .map_err(binding)?,
                    ),
                )
                .map_err(binding)?;
        } else {
            let held:(Vec<u8>,u64,Vec<u8>,u64)=db.query_row("SELECT scope,generation,txid,reserved_bytes FROM local_delivery_consumption WHERE event_id=?1",[row.event_id.as_slice()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
            let total = self.with_journal_index(|i| {
                Ok(i.fixed_acts
                    .capacity
                    .get(&p.txid)
                    .ok_or_else(bad)?
                    .output_sql(p.seat))
            })?;
            if id(held.0)? != p.plan.execution
                || held.1 != 1
                || id(held.2)? != p.txid
                || held.3 == 0
                || held.3 > total
            {
                return Err(bad());
            }
            credit.scope = Some(p.plan.execution);
            credit.generation = 1;
            credit.reserved_bytes = held.3;
        }
        let mut request = scope.proposal.to_vec();
        request.extend(scope.execution);
        request.extend(scope.event);
        request.extend(tagged(
            b"Roundtable/Tally/projection/proposer-event",
            &input.body,
        ));
        request.extend(desired_retained_digest(a));
        request.extend(input.created_at.to_be_bytes());
        request.extend(input.retained_at.to_be_bytes());
        let (outcome, mutation) = if before.digest() == after.digest() {
            (Intake::Duplicate, Mutation::NoChange)
        } else {
            (Intake::Added, Mutation::Transaction)
        };
        let plan = Plan::new(&request, &before, &after, outcome, mutation).map_err(binding)?;
        Ok(Prepared {
            change: Change {
                input,
                scope,
                new,
                next_refresh,
                credit,
            },
            expected: after,
            plan,
        })
    }
    pub(crate) fn complete_proposer_queue_report(&mut self, write: Write) -> ProjectionReport {
        let prepared = match write.0.into_current(self) {
            Ok(p) => p,
            Err(e) => return ProjectionReport::not_invoked(e),
        };
        let scope = prepared.change.scope;
        if !self.musig2_chain_fresh(&Txid::from_byte_array(scope.txid)) {
            #[cfg(debug_assertions)]
            if std::env::var_os("MDK_TALLY_TRACE").is_some() {
                eprintln!("Tally proposer queue refused: stage=invoke reason=chain");
            }
            return ProjectionReport::not_invoked(LedgerError::StaleProposal);
        }
        let report=self.complete_projection(prepared,|tx,change|{
            let i=change.input;let a=i.artifact;
            if change.new[0]{tx.execute("INSERT INTO retained_artifacts(logical_id,author,seal_json,txid,retained_at,next_refresh_at) VALUES(?1,?2,?3,?4,?5,?6)",params![a.logical_id.as_slice(),a.author.serialize().as_slice(),a.seal_json,change.scope.txid.as_slice(),i.retained_at,change.next_refresh]).map_err(|_|LedgerError::Io)?;}
            if change.new[1]{tx.execute("INSERT INTO musig2_delivery(event,logical) VALUES(?1,?2)",params![i.event.as_slice(),a.logical_id.as_slice()]).map_err(|_|LedgerError::Io)?;}
            if change.new[2]{tx.execute("INSERT INTO outbox(event_id,txid,event_json,relay_list_hash,size_class,created_at) VALUES(?1,?2,?3,?4,?5,?6)",params![i.event.as_slice(),change.scope.txid.as_slice(),i.body,i.routes.as_slice(),i.size_class,i.created_at]).map_err(|_|LedgerError::Io)?;}
            if change.new[3]{tx.execute("INSERT INTO proposal_publications(event_id,txid,is_control) VALUES(?1,?2,0)",params![i.event.as_slice(),change.scope.txid.as_slice()]).map_err(|_|LedgerError::Io)?;}
            if change.new[4]{local_delivery_consumption::apply_delivery_consumption(tx,&change.credit)?;}
            #[cfg(feature="test-support")]
            crate::table::cut::Cut::FixedProposerQueueWritten.reached();
            Ok(())
        });
        #[cfg(any(test, feature = "test-support"))]
        if matches!(
            report.outcome(),
            ProjectionOutcome::Fact(roundtable_core::store::tally_projection::Fact::Committed(_))
        ) {
            crate::table::cut::Cut::FixedProposerQueueCommitted.reached();
        }
        report
    }
}
fn desired_retained_digest(a: &RetainedArtifact) -> [u8; 32] {
    tagged(b"Roundtable/Tally/projection/proposer-seal", &a.seal_json)
}
