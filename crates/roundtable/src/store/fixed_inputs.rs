//! Incoming contribution capacity owned by protected local signing plans.
//! SQL can project or lose a contribution, but cannot create its reservation.
use super::*;
use crate::motion::sign_protocol;
use rusqlite::OptionalExtension;

// Body plus the largest accepted original seal and indexed-row allowance.
// Honest minimum envelope sizes are not a bound on a member's valid carrier.
pub(crate) const INPUT_BYTES: u64 =
    sign_protocol::MAX_APPROVAL_BYTES as u64 + crate::socket::event::MAX_EVENT_BYTES as u64 + 4096;

pub(super) fn input_slot(txid: [u8; 32], manifest: [u8; 32], author: u8) -> [u8; 32] {
    let mut identity = vec![1, author];
    identity.extend(txid);
    identity.extend(manifest);
    sign_protocol::digest(b"inbox-slot", &identity)
}
struct Promise {
    txid: [u8; 32],
    manifest: Option<[u8; 32]>,
    authors: u32,
}
impl Ledger {
    /// Every payment that still owes this device private signing work: active
    /// signing scopes plus closed cleanups. Bounded by the payment capacity.
    pub(crate) fn fixed_owed_payments(&self) -> Result<Vec<Txid>, LedgerError> {
        self.with_journal_index(|i| {
            Ok(i.fixed_acts
                .active
                .iter()
                .chain(i.fixed_acts.closed_cleanup.iter())
                .copied()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(Txid::from_byte_array)
                .collect())
        })
    }
    /// Rotate active signing scopes and unreleased payment work. Completed
    /// public recovery uses its own queue, so history cannot occupy this cursor.
    pub(crate) fn fixed_pending_payment(
        &self,
        after: Option<Txid>,
    ) -> Result<Option<Txid>, LedgerError> {
        self.with_journal_index(|i| {
            let after = after.map(|id| id.to_byte_array());
            let sets = [&i.fixed_acts.active, &i.fixed_acts.closed_cleanup];
            let next = after
                .and_then(|a| {
                    sets.iter()
                        .filter_map(|set| {
                            set.range((std::ops::Bound::Excluded(a), std::ops::Bound::Unbounded))
                                .next()
                        })
                        .min()
                })
                .or_else(|| sets.iter().filter_map(|set| set.first()).min());
            Ok(next.copied().map(Txid::from_byte_array))
        })
    }
    /// A startup discovery cursor over protected admitted/local payment keys.
    /// One distinct payment per call, without allocating or rescanning history.
    /// The caller still authenticates the held manifests and checks lifecycle;
    /// neither an index entry nor this cursor is signing permission.
    pub(crate) fn tally_next_repair_payment(
        &self,
        after: Option<Txid>,
    ) -> Result<Option<Txid>, LedgerError> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.with_journal_index(|i| {
            let next = if let Some(after) = after.map(|id| id.to_byte_array()) {
                [
                    i.admission
                        .fixed_by_proposer
                        .range((Excluded((after, u8::MAX)), Unbounded))
                        .next()
                        .map(|((txid, _), _)| *txid),
                    i.fixed_acts
                        .capacity
                        .range((Excluded(after), Unbounded))
                        .next()
                        .map(|(txid, _)| *txid),
                ]
            } else {
                [
                    i.admission
                        .fixed_by_proposer
                        .first_key_value()
                        .map(|((txid, _), _)| *txid),
                    i.fixed_acts
                        .capacity
                        .first_key_value()
                        .map(|(txid, _)| *txid),
                ]
            };
            Ok(next.into_iter().flatten().min().map(Txid::from_byte_array))
        })
    }

    fn fixed_input_promises(&self) -> Result<Vec<Promise>, LedgerError> {
        self.with_journal_index(|i| {
            let mut promises = Vec::new();
            for c in i
                .fixed_acts
                .active
                .iter()
                .filter_map(|id| i.fixed_acts.capacity.get(id))
            {
                for proposer in 0..c.members {
                    let manifest = c
                        .assigned
                        .get(&proposer)
                        .and_then(|id| {
                            if proposer == c.author {
                                i.fixed_acts
                                    .proposers
                                    .entries
                                    .get(id)
                                    .and_then(|p| p.manifest_id)
                            } else {
                                i.fixed_acts.acts.get(id).map(|a| a.plan.manifest)
                            }
                        })
                        .or_else(|| c.roots.get(&proposer).map(|r| r.id))
                        .or_else(|| {
                            i.admission
                                .fixed_by_proposer
                                .get(&(c.txid, proposer))
                                .and_then(|id| i.admission.entries.get(id))
                                .filter(|e| {
                                    e.phase == super::admission::Phase::Applied && !e.cleaned
                                })
                                .and_then(|e| e.prepared.fixed_manifest)
                        });
                    promises.push(Promise {
                        txid: c.txid,
                        manifest,
                        authors: ((1u32 << c.members) - 1)
                            & !(1u32 << c.author)
                            & if proposer == c.author {
                                u32::MAX
                            } else {
                                !(1u32 << proposer)
                            },
                    });
                }
            }
            Ok(promises)
        })
    }
    /// Remaining growth beyond the optional inbox's own declared tail.
    /// Together the two accounts always cover one full input per expected seat.
    /// Rejection/deletion and database rollback restore this room automatically.
    pub(crate) fn fixed_input_future(&self) -> Result<u64, LedgerError> {
        let mut future = 0u64;
        for p in self.fixed_input_promises()? {
            for author in 0..20 {
                if p.authors & (1 << author) == 0 {
                    continue;
                }
                let materialized=match p.manifest {
                    None=>0,
                    Some(manifest)=>self.store.connection.query_row(
                        "SELECT reserved FROM fixed_inbox_slots WHERE slot=?1 AND author=?2 AND kind=1 AND txid=?3 AND object=?4",
                        rusqlite::params![input_slot(p.txid,manifest,author).as_slice(),author,p.txid.as_slice(),manifest.as_slice()],
                        |r|r.get::<_,u64>(0)).optional()?.unwrap_or(0)
                };
                future = future
                    .checked_add(
                        INPUT_BYTES
                            .checked_sub(materialized)
                            .ok_or(LedgerError::ContextMismatch)?,
                    )
                    .ok_or(LedgerError::Capacity)?;
            }
        }
        Ok(future)
    }
    pub(super) fn fixed_input_expected(
        &self,
        txid: &Txid,
        manifest: [u8; 32],
        author: u8,
    ) -> Result<bool, LedgerError> {
        if author >= 20 {
            return Ok(false);
        }
        Ok(self.fixed_input_promises()?.iter().any(|p| {
            p.txid == txid.to_byte_array()
                && p.manifest == Some(manifest)
                && p.authors & (1 << author) != 0
        }))
    }
}
