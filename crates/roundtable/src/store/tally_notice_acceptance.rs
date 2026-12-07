//! Accepted public proof delivery, independent of live signing/chain authority.
use super::*;
use crate::store::orderings::{journal_worker, ProtocolRead, SupplyFlight, SupplyWrite};
use std::task::Poll;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AcceptedSlot {
    slot: Id,
    checkpoint: Id,
    event: Id,
    routes: Id,
}
#[derive(Clone, Debug, Eq, PartialEq)]
struct Accepted {
    header: Id,
    notice: crate::store::tally_supply::Notice,
    slots: [AcceptedSlot; 2],
}

/// A move-only candidate for the exact two accepted proof slots. Native reads
/// may refresh projections; they do not append acceptance or remove proofs.
pub(crate) struct NoticeAcceptance {
    read: ProtocolRead<Accepted>,
}
impl Ledger {
    fn accepted_notice(&self, header: Id, routes: Id) -> Result<Accepted, LedgerError> {
        let notice = self
            .tally_supply()?
            .notices
            .get(&header)
            .cloned()
            .ok_or(LedgerError::ContextMismatch)?;
        if !notice.valid(header) {
            return Err(LedgerError::ContextMismatch);
        }
        let accepted = |checkpoint: Id| -> Result<AcceptedSlot, LedgerError> {
            let expected_slot = slot(checkpoint, routes);
            let event: Vec<u8> = self.store.connection.query_row(
                "SELECT e.event FROM tally_notice_items i JOIN tally_notice_events e ON e.slot=i.slot WHERE i.header=?1 AND i.checkpoint=?2 AND e.slot=?3 AND e.checkpoint=?2 AND e.relay_hash=?4 AND e.accepted=1",
                params![header.as_slice(), checkpoint.as_slice(), expected_slot.as_slice(), routes.as_slice()], |r| r.get(0))
                .optional().map_err(|_| LedgerError::Io)?.ok_or(LedgerError::ContextMismatch)?;
            Ok(AcceptedSlot {
                slot: expected_slot,
                checkpoint,
                event: event.try_into().map_err(|_| LedgerError::ContextMismatch)?,
                routes,
            })
        };
        let slots = [
            accepted(notice.activation.event())?,
            accepted(notice.retirement.event())?,
        ];
        Ok(Accepted {
            header,
            notice,
            slots,
        })
    }
    pub(crate) fn prepare_tally_notice_acceptance(
        &self,
        header: Id,
        routes: Id,
    ) -> Result<NoticeAcceptance, LedgerError> {
        Ok(NoticeAcceptance {
            read: self.protocol_read(|ledger| ledger.accepted_notice(header, routes))?,
        })
    }
}
impl NoticeAcceptance {
    fn prepare(self, ledger: &mut Ledger) -> Result<(SupplyWrite, Record), LedgerError> {
        let facts = self.read.current(ledger)?.clone();
        if facts != ledger.accepted_notice(facts.header, facts.slots[0].routes)? {
            #[cfg(test)]
            TallyIntakeExecution::test_trace_refusal("notice_acceptance_facts_changed");
            return Err(LedgerError::StaleProposal);
        }
        let expected = Record::NoticeAccepted {
            header: facts.header,
            retirement: facts.notice.retirement.event(),
        };
        let write = ledger.prepare_supply_write(expected.clone())?;
        Ok((write, expected))
    }
    /// Call only after reserving the original Member's completion capacity.
    pub(crate) fn dispatch(
        self,
        ledger: &mut Ledger,
        lane: journal_worker::Reservation,
    ) -> Result<NoticeAcceptanceFlight, LedgerError> {
        let (write, expected) = self.prepare(ledger)?;
        Ok(NoticeAcceptanceFlight {
            owner: ledger.barriers.clone(),
            lease: Some(ledger.store.lease.clone()),
            flight: Some(write.dispatch(lane)),
            phase: AcceptancePhase::Receipt,
            sql_units: 0,
            expected,
        })
    }
    #[cfg(test)]
    pub(super) fn complete(self, ledger: &mut Ledger) -> Result<(), LedgerError> {
        let (write, expected) = self.prepare(ledger)?;
        let record = write.write().complete(ledger)?;
        finish(ledger, &expected, record)
    }
}

enum AcceptancePhase {
    Receipt,
    Sql,
    Proof(SigningCleanup),
    Done,
    Failed(LedgerError),
}
pub(crate) struct NoticeAcceptanceFlight {
    owner: Arc<Barriers>,
    lease: Option<Arc<crate::store::lease::Lease>>,
    flight: Option<SupplyFlight>,
    phase: AcceptancePhase,
    sql_units: usize,
    expected: Record,
}
impl NoticeAcceptanceFlight {
    pub(crate) fn ready(&mut self) -> bool {
        self.flight.as_mut().is_none_or(SupplyFlight::ready)
    }
    /// One receipt, one exact SQL cleanup unit, or one bounded proof-file turn.
    /// The original acceptance duty stays pending through all these stages.
    pub(crate) fn poll(&mut self, ledger: &mut Ledger) -> Poll<Result<(), LedgerError>> {
        // Ownership remains binding after the journal flight is consumed and
        // before proof cleanup is constructed. Never prune a different store.
        if !Arc::ptr_eq(&self.owner, &ledger.barriers) {
            return Poll::Ready(Err(LedgerError::ContextMismatch));
        }
        let result = self.step(ledger);
        if let Poll::Ready(result) = &result {
            // The adapter already fences uncertain journal/SQL/file effects.
            // A positively aborted SQL unit preserves its known refusal and
            // the durable acceptance, without poisoning a healthy opening.
            if let Err(error) = result {
                self.phase = AcceptancePhase::Failed(*error);
            }
            self.lease = None;
        }
        result
    }
    fn step(&mut self, ledger: &mut Ledger) -> Poll<Result<(), LedgerError>> {
        match &mut self.phase {
            AcceptancePhase::Receipt => {
                let Some(flight) = &mut self.flight else {
                    return Poll::Ready(Err(LedgerError::ReopenRequired));
                };
                let mut written = match flight.poll(ledger) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(written)) => written,
                };
                let record = match written.complete(ledger) {
                    Ok(record) => record,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                if record != self.expected {
                    ledger.require_reopen();
                    return Poll::Ready(Err(LedgerError::ReopenRequired));
                }
                self.flight = None;
                self.phase = AcceptancePhase::Sql;
                #[cfg(any(test, feature = "test-support"))]
                crate::table::cut::Cut::TallyNoticeAccepted.reached();
                Poll::Pending
            }
            AcceptancePhase::Sql => {
                let result = (|| {
                    if let Some(target) = ledger.next_tally_notice_cleanup()? {
                        if self.sql_units >= crate::store::tally_supply::MAX_OBLIGATIONS * 3 {
                            return Err(LedgerError::Capacity);
                        }
                        let write = ledger.prepare_tally_notice_cleanup(target)?;
                        ledger
                            .complete_tally_notice_cleanup_report(write)
                            .into_result()?;
                        self.sql_units += 1;
                    } else {
                        #[cfg(any(test, feature = "test-support"))]
                        crate::table::cut::Cut::TallyNoticeSqlRemoved.reached();
                        self.phase = AcceptancePhase::Proof(ledger.start_signing_cleanup()?);
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => Poll::Pending,
                    Err(error) => Poll::Ready(Err(error)),
                }
            }
            AcceptancePhase::Proof(cleanup) => match cleanup.step(ledger) {
                Ok(Poll::Pending) => Poll::Pending,
                Err(error) => Poll::Ready(Err(error)),
                Ok(Poll::Ready(())) => {
                    self.phase = AcceptancePhase::Done;
                    #[cfg(any(test, feature = "test-support"))]
                    crate::table::cut::Cut::TallyNoticeProofsRemoved.reached();
                    Poll::Ready(Ok(()))
                }
            },
            AcceptancePhase::Done => Poll::Ready(Err(LedgerError::ContextMismatch)),
            AcceptancePhase::Failed(error) => Poll::Ready(Err(*error)),
        }
    }
}
#[cfg(test)]
fn finish(ledger: &mut Ledger, expected: &Record, record: Record) -> Result<(), LedgerError> {
    if record != *expected {
        return Err(LedgerError::ContextMismatch);
    }
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::TallyNoticeAccepted.reached();
    ledger.cleanup_tally_notices()?;
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::TallyNoticeSqlRemoved.reached();
    ledger.cleanup_unprepared_signing()?;
    #[cfg(any(test, feature = "test-support"))]
    crate::table::cut::Cut::TallyNoticeProofsRemoved.reached();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixed;
    impl Entropy for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Option<()> {
            out.fill(93);
            Some(())
        }
    }
    #[test]
    fn proof_cleanup_notice_sql_stage_keeps_original_owner_and_lease() {
        // Isolate the new post-receipt boundary. Actual acceptance and journal
        // ordering are exercised by the Member notice/async regressions.
        let path =
            std::env::temp_dir().join(format!("notice-cleanup-owner-{}", std::process::id()));
        crate::os::fs::create_dir(&path).unwrap();
        let layout = StoreLayout::beside(&path, "member");
        let other_layout = StoreLayout::beside(&path, "other");
        let mut ledger = Ledger::open(&layout, &mut Fixed).unwrap();
        let mut other = Ledger::open(&other_layout, &mut Fixed).unwrap();
        let mut flight = NoticeAcceptanceFlight {
            owner: ledger.barriers.clone(),
            lease: Some(ledger.store.lease.clone()),
            flight: None,
            phase: AcceptancePhase::Sql,
            sql_units: 0,
            expected: Record::NoticeAccepted {
                header: [1; 32],
                retirement: [2; 32],
            },
        };
        assert!(matches!(
            flight.poll(&mut other),
            Poll::Ready(Err(LedgerError::ContextMismatch))
        ));
        assert!(matches!(flight.phase, AcceptancePhase::Sql));
        assert!(other.ensure_usable().is_ok());
        assert!(flight.poll(&mut ledger).is_pending());
        drop(ledger);
        assert!(Ledger::open(&layout, &mut Fixed).is_err());
        drop(flight);
        let reopened = Ledger::open(&layout, &mut Fixed).unwrap();
        drop(reopened);
        drop(other);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
}
