//! Pure, checked accounting for retained table resources.
//!
//! A charge represents actual bytes plus already promised future bytes. Moving
//! a promise into an actual object does not call `admit` a second time; only the
//! unused difference is released after the durable transition that ends it.

use serde::{Deserialize, Serialize};

pub(crate) const MAX_MEMBERS: usize = 20;
pub(crate) const MIB: u64 = 1024 * 1024;
// A 20-member payment promises 62,939,648 SQL bytes before consent. Preserve
// the previous optional ceiling and its original 8 MiB recovery margin while
// admitting that maximum workload. Journal, peer and physical limits are
// independent; this is a bounded logical policy, not a disk-space guarantee.
pub(crate) const SQL_LIMIT: u64 = 128 * MIB;
pub(crate) const OPTIONAL_SQL_LIMIT: u64 = 56 * MIB;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Owner {
    Peer(u8),
    Local,
    Recovered,
    Legacy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum Priority {
    /// New peer state and refresh traffic may not spend protected headroom.
    OptionalPeer,
    /// A previously accepted obligation or verified bounded recovery.
    Protected,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Charge {
    pub journal_bytes: u64,
    pub sql_bytes: u64,
    pub blob_bytes: u64,
    pub blob_files: u64,
}

impl Charge {
    pub(crate) fn checked_add(self, other: Self) -> Option<Self> {
        Some(Self {
            journal_bytes: self.journal_bytes.checked_add(other.journal_bytes)?,
            sql_bytes: self.sql_bytes.checked_add(other.sql_bytes)?,
            blob_bytes: self.blob_bytes.checked_add(other.blob_bytes)?,
            blob_files: self.blob_files.checked_add(other.blob_files)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) enum BudgetError {
    InvalidSeat,
    Overflow,
    Exhausted,
    Underflow,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct PoolUsage {
    pub total: u64,
    pub peer_total: u64,
    pub peer_by_seat: [u64; MAX_MEMBERS],
}

#[derive(Clone, Copy)]
struct Limits {
    total: u64,
    peer_total: u64,
    peer_per_seat: u64,
    peer_floor: u64,
    protected_headroom: u64,
}

impl PoolUsage {
    fn admit(
        &mut self,
        owner: Owner,
        priority: Priority,
        charge: u64,
        members: u8,
        limits: Limits,
    ) -> Result<(), BudgetError> {
        let maximum = match priority {
            Priority::OptionalPeer => limits.total - limits.protected_headroom,
            Priority::Protected => limits.total,
        };
        let total = self
            .total
            .checked_add(charge)
            .ok_or(BudgetError::Overflow)?;
        if total > maximum {
            return Err(BudgetError::Exhausted);
        }
        if let Owner::Peer(seat) = owner {
            if usize::from(seat) >= usize::from(members) || !(2..=20).contains(&members) {
                return Err(BudgetError::InvalidSeat);
            }
            let seat_index = usize::from(seat);
            let seat_total = self.peer_by_seat[seat_index]
                .checked_add(charge)
                .ok_or(BudgetError::Overflow)?;
            if seat_total > limits.peer_per_seat {
                return Err(BudgetError::Exhausted);
            }
            let peer_total = self
                .peer_total
                .checked_add(charge)
                .ok_or(BudgetError::Overflow)?;
            let reserved_floors = (0..usize::from(members))
                .filter(|&index| index != seat_index)
                .try_fold(0_u64, |sum, index| {
                    sum.checked_add(limits.peer_floor.saturating_sub(self.peer_by_seat[index]))
                })
                .ok_or(BudgetError::Overflow)?;
            if peer_total
                .checked_add(reserved_floors)
                .ok_or(BudgetError::Overflow)?
                > limits.peer_total
            {
                return Err(BudgetError::Exhausted);
            }
            self.peer_by_seat[seat_index] = seat_total;
            self.peer_total = peer_total;
        }
        self.total = total;
        Ok(())
    }

    fn release(&mut self, owner: Owner, amount: u64) -> Result<(), BudgetError> {
        let total = self
            .total
            .checked_sub(amount)
            .ok_or(BudgetError::Underflow)?;
        if let Owner::Peer(seat) = owner {
            let seat_index = usize::from(seat);
            let current = self
                .peer_by_seat
                .get_mut(seat_index)
                .ok_or(BudgetError::InvalidSeat)?;
            *current = current.checked_sub(amount).ok_or(BudgetError::Underflow)?;
            self.peer_total = self
                .peer_total
                .checked_sub(amount)
                .ok_or(BudgetError::Underflow)?;
        }
        self.total = total;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Budget {
    pub journal: PoolUsage,
    pub sql: PoolUsage,
    pub blob_bytes: PoolUsage,
    pub blob_files: PoolUsage,
}

impl Budget {
    /// Validate the reconstructed counters without refusing an older store
    /// merely because it already exceeds a newly introduced policy ceiling.
    /// Admission still applies the hard ceiling to every new charge.
    pub(crate) fn validate(&self, members: u8) -> Result<(), BudgetError> {
        if !(2..=20).contains(&members) {
            return Err(BudgetError::InvalidSeat);
        }
        for pool in [&self.journal, &self.sql, &self.blob_bytes, &self.blob_files] {
            let sum = pool
                .peer_by_seat
                .iter()
                .try_fold(0_u64, |total, value| total.checked_add(*value))
                .ok_or(BudgetError::Overflow)?;
            if sum != pool.peer_total
                || pool.peer_total > pool.total
                || pool.peer_by_seat[usize::from(members)..]
                    .iter()
                    .any(|amount| *amount != 0)
            {
                return Err(BudgetError::InvalidSeat);
            }
        }
        Ok(())
    }

    pub(crate) fn admit(
        &mut self,
        owner: Owner,
        priority: Priority,
        charge: Charge,
        members: u8,
    ) -> Result<(), BudgetError> {
        self.validate(members)?;
        let mut next = self.clone();
        next.journal.admit(
            owner,
            priority,
            charge.journal_bytes,
            members,
            Limits {
                total: 64 * MIB,
                peer_total: 32 * MIB,
                peer_per_seat: 2 * MIB,
                peer_floor: MIB / 2,
                protected_headroom: 8 * MIB,
            },
        )?;
        next.sql.admit(
            owner,
            priority,
            charge.sql_bytes,
            members,
            Limits {
                total: SQL_LIMIT,
                peer_total: 32 * MIB,
                peer_per_seat: 2 * MIB,
                peer_floor: MIB / 2,
                protected_headroom: SQL_LIMIT - OPTIONAL_SQL_LIMIT,
            },
        )?;
        next.blob_bytes.admit(
            owner,
            priority,
            charge.blob_bytes,
            members,
            Limits {
                total: 256 * MIB,
                peer_total: 128 * MIB,
                peer_per_seat: 16 * MIB,
                peer_floor: 2 * MIB,
                protected_headroom: 64 * MIB,
            },
        )?;
        next.blob_files.admit(
            owner,
            priority,
            charge.blob_files,
            members,
            Limits {
                total: 8_192,
                peer_total: 4_096,
                peer_per_seat: 512,
                peer_floor: 64,
                protected_headroom: 2_048,
            },
        )?;
        *self = next;
        Ok(())
    }

    /// Release only after a separately durable transition proves that this
    /// charge is no longer an actual object or an outstanding promise.
    pub(crate) fn release(&mut self, owner: Owner, charge: Charge) -> Result<(), BudgetError> {
        let mut next = self.clone();
        next.journal.release(owner, charge.journal_bytes)?;
        next.sql.release(owner, charge.sql_bytes)?;
        next.blob_bytes.release(owner, charge.blob_bytes)?;
        next.blob_files.release(owner, charge.blob_files)?;
        *self = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_three_pools_admit_atomically() {
        let mut budget = Budget::default();
        let before = budget.clone();
        assert_eq!(
            budget.admit(
                Owner::Peer(1),
                Priority::OptionalPeer,
                Charge {
                    journal_bytes: MIB,
                    sql_bytes: 2 * MIB + 1,
                    blob_bytes: MIB,
                    blob_files: 1,
                },
                3
            ),
            Err(BudgetError::Exhausted)
        );
        assert_eq!(budget, before);
    }

    #[test]
    fn seat_limit_and_reserved_floors_preserve_other_member_room() {
        let mut budget = Budget::default();
        budget
            .admit(
                Owner::Peer(0),
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: 2 * MIB,
                    ..Charge::default()
                },
                20,
            )
            .unwrap();
        assert_eq!(
            budget.admit(
                Owner::Peer(0),
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                20
            ),
            Err(BudgetError::Exhausted)
        );
        budget
            .admit(
                Owner::Peer(19),
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: MIB / 2,
                    ..Charge::default()
                },
                20,
            )
            .unwrap();
    }

    #[test]
    fn optional_work_cannot_spend_protected_headroom() {
        let mut budget = Budget::default();
        budget
            .admit(
                Owner::Local,
                Priority::Protected,
                Charge {
                    sql_bytes: 56 * MIB,
                    ..Charge::default()
                },
                2,
            )
            .unwrap();
        assert_eq!(
            budget.admit(
                Owner::Peer(0),
                Priority::OptionalPeer,
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                },
                2
            ),
            Err(BudgetError::Exhausted)
        );
        budget
            .admit(
                Owner::Recovered,
                Priority::Protected,
                Charge {
                    sql_bytes: 8 * MIB,
                    ..Charge::default()
                },
                2,
            )
            .unwrap();
    }

    #[test]
    fn release_checks_underflow_without_partial_change() {
        let mut budget = Budget::default();
        let before = budget.clone();
        assert_eq!(
            budget.release(
                Owner::Peer(0),
                Charge {
                    sql_bytes: 1,
                    ..Charge::default()
                }
            ),
            Err(BudgetError::Underflow)
        );
        assert_eq!(budget, before);
    }

    #[test]
    fn reconstructed_counters_must_equal_their_seat_sum() {
        let mut budget = Budget::default();
        budget.sql.peer_total = 1;
        assert_eq!(budget.validate(2), Err(BudgetError::InvalidSeat));
    }
}
