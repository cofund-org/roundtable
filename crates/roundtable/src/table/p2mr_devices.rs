//! Device records of a Post-quantum table (`docs/post-quantum-multisig.md` §3, "Lanes, gap
//! limits and new keys"; `docs/p2mr-multisig-spec.md` §3).
//!
//! A member announces a new device id, and with it a new static key, in a device record
//! signed statelessly by its identity key. It does so after a restore, after a detected
//! rollback or clone, or near exhaustion. This module holds the protocol side, over the
//! table's P2MR database:
//!
//! - **Publication** ([`start_positions`], [`P2mrStore::put_own_record`]): the new key starts
//!   beyond every position in use — every proposal's inputs and change, every position the
//!   wallet found on the chain, and the table's shown receive address — and never below the
//!   seat's previous record. The record is journaled before it is sent.
//! - **Intake** ([`intake`]): a record must open under its seat's identity key from the
//!   Agreement, name this table's setup id, and be accepted after the seat's last record
//!   ([`DeviceRecord::accept_after`]): the next epoch, a device id never seen in the table,
//!   start positions that never decrease, and a static key equal to no other key. A record
//!   for a later epoch waits for the ones before it. These checks use only the records, so
//!   every member reaches the same decision.
//! - **Conflicts and alarms**: a second valid record for an accepted seat and epoch is kept
//!   beside the first and raises the compromised-words alarm for that seat. A record for this
//!   member's own seat that this installation did not write raises the same alarm, and this
//!   installation becomes read-only for the table.
//! - **Re-publication**: every member re-publishes every record it holds for as long as the
//!   table runs, so a member that was away still learns every key.
//!
//! The member's glue (drawing the device id through its custody and entropy, minting the
//! wraps, rebuilding the table's [`P2mrTable`] from the accepted records) lives with the rest
//! of the spending path in `crate::table::member::p2mr_spend`.
//!
//! [`P2mrTable`]: roundtable_core::spend_verification::script::p2mr::P2mrTable

use std::collections::BTreeSet;

use bitcoin::hashes::{sha256, Hash as _};
use roundtable_p2mr::{Coordinates, DeviceId, DeviceRecord, Keychain, LaneStarts, P2mrKey};
use rusqlite::{params, OptionalExtension};

use crate::store::orderings::LedgerError;
use crate::table::negotiation::KeyBinding;
use crate::table::p2mr_state::P2mrStore;
use crate::table::p2mr_wire::Proposal;

/// The largest device record carried: a body for up to 32 lanes and its 5,777-byte signature.
pub const MAX_RECORD_BYTES: usize = 8 * 1024;
/// A key with this few positions left draws a new device id.
pub const NEAR_EXHAUSTION: u64 = 1_024;
/// How often every held record is published again.
pub const REPUBLISH_SECONDS: u64 = 24 * 60 * 60;
/// At most this many records wait for an earlier epoch.
const MAX_WAITING: usize = 64;

const RECORD_WANTED: &str = "device_record_wanted";
const SWEEP_WANTED: &str = "sweep_wanted";
const READ_ONLY: &str = "read_only";
const REPUBLISHED_AT: &str = "device_records_published_at";
/// 0 while a restored seat waits for its first chain read, 1 after it.
const CHAIN_READ: &str = "chain_read_since_restore";

const WAITING: i64 = 0;
const ACCEPTED: i64 = 1;
const CONFLICTING: i64 = 2;

/// Why a member draws a new device id.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NewDevice {
    /// The wallet was restored from its recovery words: the old device id's state cannot be
    /// known, so its key signs statelessly for good.
    Restore,
    /// A rollback or a clone was detected.
    Rollback,
    /// The key is close to its last position.
    Exhaustion,
}

impl NewDevice {
    pub(crate) fn code(self) -> u64 {
        match self {
            Self::Restore => 1,
            Self::Rollback => 2,
            Self::Exhaustion => 3,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Restore),
            2 => Some(Self::Rollback),
            3 => Some(Self::Exhaustion),
            _ => None,
        }
    }
}

/// Why a seat's recovery words may be compromised.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Compromise {
    /// Two different valid records for one epoch: only the words can sign a second one.
    ConflictingRecords,
    /// A record for this member's own seat that this installation did not write.
    ForeignRecord,
}

/// One accepted device record, as the Members page shows it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AcceptedRecord {
    /// The seat.
    pub seat: u8,
    /// Its epoch: 1 for the first record after the Offer.
    pub epoch: u32,
    /// The new device id.
    pub device: [u8; 20],
    /// Where the new key starts, for every lane.
    pub starts: Vec<LaneStarts>,
    /// Whether this installation wrote it.
    pub own: bool,
    /// Whether some start position lies more than the gap limit beyond the highest position
    /// this member has seen in use: a warning, not a rejection.
    pub far_ahead: bool,
}

/// A Post-quantum table's device records and the states they lead to.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct P2mrDeviceStatus {
    /// Every accepted record, by seat and epoch.
    pub accepted: Vec<AcceptedRecord>,
    /// Seats and epochs with a second, conflicting record.
    pub conflicts: Vec<(u8, u32)>,
    /// Seats whose recovery words may be compromised: the wallet offers to move the funds
    /// to a new table.
    pub compromised: Vec<(u8, Compromise)>,
    /// This installation saw a newer record for its own seat that it did not write: it is
    /// read-only for this table and offers to remove it from this device.
    pub read_only: bool,
    /// A rollback or a clone was detected: the coins at the old key should move to new
    /// addresses.
    pub sweep_wanted: bool,
    /// A new device id is wanted and not yet announced.
    pub record_wanted: Option<NewDevice>,
}

/// What intake did with one record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecordIntake {
    /// It was accepted for its seat and epoch.
    Accepted,
    /// It waits for an earlier epoch of its seat.
    Waiting,
    /// It is a second valid record for an accepted epoch: kept, and the seat is alarmed.
    Conflict,
    /// Already held.
    Duplicate,
    /// It does not open under its seat's identity key, or cannot follow the seat's records.
    Refused,
}

/// The table a record is judged in: its setup id and every seat's Offer binding, in seat
/// order.
pub(crate) struct Seats<'a> {
    /// The setup id.
    pub setup: [u8; 32],
    /// Every seat's [`KeyBinding::P2mr`].
    pub bindings: &'a [KeyBinding],
}

impl Seats<'_> {
    fn identity(&self, seat: u8) -> Option<P2mrKey> {
        match self.bindings.get(usize::from(seat))? {
            KeyBinding::P2mr { identity_key, .. } => P2mrKey::from_slice(identity_key).ok(),
            _ => None,
        }
    }

    /// Epoch 0 of a seat: its Offer, starting at position 0 everywhere.
    pub(crate) fn offer(&self, seat: u8) -> Option<DeviceRecord> {
        match self.bindings.get(usize::from(seat))? {
            KeyBinding::P2mr {
                device, static_key, ..
            } => Some(DeviceRecord {
                setup_id: self.setup,
                seat,
                epoch: 0,
                device: DeviceId(*device),
                static_key: P2mrKey::from_slice(static_key).ok()?,
                starts: vec![LaneStarts::default(); self.bindings.len()],
            }),
            _ => None,
        }
    }

    /// Every key of the Agreement: no record's key may equal one of them.
    fn keys(&self) -> BTreeSet<P2mrKey> {
        self.bindings
            .iter()
            .filter_map(|binding| match binding {
                KeyBinding::P2mr {
                    static_key,
                    identity_key,
                    ..
                } => Some([
                    P2mrKey::from_slice(static_key).ok()?,
                    P2mrKey::from_slice(identity_key).ok()?,
                ]),
                _ => None,
            })
            .flatten()
            .collect()
    }
}

struct Row {
    seat: u8,
    epoch: u32,
    digest: [u8; 32],
    record: DeviceRecord,
    state: i64,
    own: bool,
}

fn encode_starts(starts: &[LaneStarts]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 * starts.len());
    for lane in starts {
        out.extend_from_slice(&lane.receive.to_be_bytes());
        out.extend_from_slice(&lane.change.to_be_bytes());
    }
    out
}

fn decode_starts(bytes: &[u8]) -> Vec<LaneStarts> {
    bytes
        .chunks_exact(8)
        .map(|lane| LaneStarts {
            receive: u32::from_be_bytes(lane[..4].try_into().expect("4 bytes")),
            change: u32::from_be_bytes(lane[4..].try_into().expect("4 bytes")),
        })
        .collect()
}

fn body_digest(record: &DeviceRecord) -> [u8; 32] {
    sha256::Hash::hash(&record.body()).to_byte_array()
}

impl P2mrStore {
    fn record_rows(&self, setup: [u8; 32]) -> Result<Vec<Row>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT seat, epoch, digest, device, static_key, starts, state, own
             FROM record ORDER BY seat, epoch, rowid",
        )?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, u8>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, [u8; 32]>(2)?,
                row.get::<_, [u8; 20]>(3)?,
                row.get::<_, Vec<u8>>(4)?,
                row.get::<_, Vec<u8>>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)? == 1,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (seat, epoch, digest, device, static_key, starts, state, own) = row?;
            out.push(Row {
                seat,
                epoch,
                digest,
                record: DeviceRecord {
                    setup_id: setup,
                    seat,
                    epoch,
                    device: DeviceId(device),
                    static_key: P2mrKey::from_slice(&static_key).map_err(|_| LedgerError::Io)?,
                    starts: decode_starts(&starts),
                },
                state,
                own,
            });
        }
        Ok(out)
    }

    fn insert_record(
        &self,
        record: &DeviceRecord,
        bytes: &[u8],
        own: bool,
    ) -> Result<bool, LedgerError> {
        let changed = self.connection.execute(
            "INSERT OR IGNORE INTO record
                 (seat, epoch, digest, bytes, device, static_key, starts, state, own)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                record.seat,
                record.epoch,
                body_digest(record),
                bytes,
                record.device.0,
                record.static_key.as_bytes().as_slice(),
                encode_starts(&record.starts),
                WAITING,
                i64::from(own)
            ],
        )?;
        Ok(changed > 0)
    }

    fn record_state(&self, record: &DeviceRecord) -> Result<Option<i64>, LedgerError> {
        Ok(self
            .connection
            .query_row(
                "SELECT state FROM record WHERE seat = ?1 AND epoch = ?2 AND digest = ?3",
                params![record.seat, record.epoch, body_digest(record)],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn set_record_state(&self, row: &Row, state: i64) -> Result<(), LedgerError> {
        self.connection.execute(
            "UPDATE record SET state = ?4 WHERE seat = ?1 AND epoch = ?2 AND digest = ?3",
            params![row.seat, row.epoch, row.digest, state],
        )?;
        Ok(())
    }

    fn drop_record(&self, row: &Row) -> Result<(), LedgerError> {
        self.connection.execute(
            "DELETE FROM record WHERE seat = ?1 AND epoch = ?2 AND digest = ?3",
            params![row.seat, row.epoch, row.digest],
        )?;
        Ok(())
    }

    fn raise_alarm(&self, seat: u8, reason: Compromise) -> Result<(), LedgerError> {
        let code = match reason {
            Compromise::ConflictingRecords => 1,
            Compromise::ForeignRecord => 2,
        };
        self.connection.execute(
            "INSERT OR IGNORE INTO alarm (seat, reason) VALUES (?1, ?2)",
            params![seat, code],
        )?;
        Ok(())
    }

    /// The accepted records of every seat, by seat and epoch: one chain per seat.
    pub(crate) fn accepted_records(
        &self,
        setup: [u8; 32],
    ) -> Result<Vec<DeviceRecord>, LedgerError> {
        Ok(self
            .record_rows(setup)?
            .into_iter()
            .filter(|row| row.state == ACCEPTED)
            .map(|row| row.record)
            .collect())
    }

    /// The wire bytes of every record held and not refused, accepted or conflicting, for
    /// re-publication.
    pub(crate) fn record_bytes(&self) -> Result<Vec<Vec<u8>>, LedgerError> {
        let mut statement = self.connection.prepare(
            "SELECT bytes FROM record WHERE state IN (1, 2) ORDER BY seat, epoch, rowid",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?;
        rows.collect::<Result<_, _>>().map_err(Into::into)
    }

    /// Journal a record this installation wrote and accept it as every member will. Refused
    /// unless it follows the seat's last accepted record.
    pub(crate) fn put_own_record(
        &self,
        seats: &Seats<'_>,
        my_seat: u8,
        record: &DeviceRecord,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        self.insert_record(record, bytes, true)?;
        settle(self, seats, my_seat)?;
        match self.record_state(record)? {
            Some(ACCEPTED) => Ok(()),
            _ => Err(LedgerError::ProposalIneligible),
        }
    }

    /// Keep a device id this installation drew, with its static key and tree cache, before
    /// its record is written.
    pub(crate) fn put_drawn(
        &self,
        device: &[u8; 20],
        static_key: &P2mrKey,
        cache: &[u8],
        reason: NewDevice,
    ) -> Result<(), LedgerError> {
        self.connection.execute(
            "INSERT OR IGNORE INTO drawn (device, static_key, cache, reason) VALUES (?1, ?2, ?3, ?4)",
            params![
                device,
                static_key.as_bytes().as_slice(),
                cache,
                reason.code() as i64
            ],
        )?;
        Ok(())
    }

    /// Every device id this installation drew after formation: `(device, static key, cache)`.
    pub(crate) fn drawn(&self) -> Result<Vec<([u8; 20], P2mrKey, Vec<u8>)>, LedgerError> {
        let mut statement = self
            .connection
            .prepare("SELECT device, static_key, cache FROM drawn ORDER BY rowid")?;
        let rows = statement.query_map([], |row| {
            Ok((
                row.get::<_, [u8; 20]>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (device, key, cache) = row?;
            out.push((
                device,
                P2mrKey::from_slice(&key).map_err(|_| LedgerError::Io)?,
                cache,
            ));
        }
        Ok(out)
    }

    /// Positions the wallet found in use on the chain.
    pub(crate) fn note_used(&self, used: &[Coordinates]) -> Result<(), LedgerError> {
        for at in used {
            self.connection.execute(
                "INSERT OR IGNORE INTO used (keychain, lane, position) VALUES (?1, ?2, ?3)",
                params![at.keychain.code(), at.lane, at.position],
            )?;
        }
        Ok(())
    }

    /// Every position known in use: those the wallet found on the chain, and every input and
    /// change output of every proposal held, which reach this device through the relays.
    pub(crate) fn positions_in_use(&self) -> Result<Vec<Coordinates>, LedgerError> {
        let mut out = Vec::new();
        {
            let mut statement = self
                .connection
                .prepare("SELECT keychain, lane, position FROM used")?;
            let rows = statement.query_map([], |row| {
                Ok((row.get::<_, u8>(0)?, row.get::<_, u8>(1)?, row.get(2)?))
            })?;
            for row in rows {
                let (keychain, lane, position) = row?;
                out.push(Coordinates {
                    keychain: if keychain == 0 {
                        Keychain::Receive
                    } else {
                        Keychain::Change
                    },
                    lane,
                    position,
                });
            }
        }
        for txid in self.proposals()? {
            if let Some(stored) = self.proposal(&txid)? {
                if let Ok(proposal) = Proposal::decode(&stored.psbt) {
                    out.extend(proposal.inputs.iter().map(|(_, at)| *at));
                    out.extend(proposal.change.iter().map(|(_, at)| *at));
                }
            }
        }
        Ok(out)
    }

    /// The wallet read the chain and reported every position in use.
    pub(crate) fn chain_read(&self) -> Result<(), LedgerError> {
        if self.meta(CHAIN_READ)? == Some(0) {
            self.set_meta(CHAIN_READ, 1)?;
        }
        Ok(())
    }

    /// A restore: a new device record waits for the wallet's first chain read.
    pub(crate) fn await_chain_read(&self) -> Result<(), LedgerError> {
        self.set_meta(CHAIN_READ, 0)
    }

    /// Whether a restored seat still waits for its first chain read.
    pub(crate) fn awaiting_chain_read(&self) -> Result<bool, LedgerError> {
        Ok(self.meta(CHAIN_READ)? == Some(0))
    }

    /// Ask for a new device id, for `reason`. A later reason does not replace a waiting one.
    pub(crate) fn want_record(&self, reason: NewDevice) -> Result<(), LedgerError> {
        if self
            .meta(RECORD_WANTED)?
            .and_then(NewDevice::from_code)
            .is_none()
        {
            self.set_meta(RECORD_WANTED, reason.code())?;
        }
        Ok(())
    }

    /// The new device id wanted and not yet announced, if any.
    pub(crate) fn record_wanted(&self) -> Result<Option<NewDevice>, LedgerError> {
        Ok(self.meta(RECORD_WANTED)?.and_then(NewDevice::from_code))
    }

    pub(crate) fn record_written(&self) -> Result<(), LedgerError> {
        self.set_meta(RECORD_WANTED, 0)
    }

    /// Mark that the coins at the old key should move to new addresses, or that they did.
    pub(crate) fn set_sweep_wanted(&self, wanted: bool) -> Result<(), LedgerError> {
        self.set_meta(SWEEP_WANTED, u64::from(wanted))
    }

    /// Whether this installation is read-only for the table.
    pub(crate) fn read_only(&self) -> Result<bool, LedgerError> {
        Ok(self.meta(READ_ONLY)? == Some(1))
    }

    /// Whether the held records are due to be published again, and if so mark them published.
    pub(crate) fn republication_due(&self, now: u64) -> Result<bool, LedgerError> {
        let due = self
            .meta(REPUBLISHED_AT)?
            .is_none_or(|at| now >= at.saturating_add(REPUBLISH_SECONDS));
        if due {
            self.set_meta(REPUBLISHED_AT, now)?;
        }
        Ok(due)
    }

    /// The device-record state for the page.
    pub(crate) fn device_status(&self, setup: [u8; 32]) -> Result<P2mrDeviceStatus, LedgerError> {
        let rows = self.record_rows(setup)?;
        let in_use = self.positions_in_use()?;
        let lanes = rows.first().map_or(0, |row| row.record.starts.len());
        let mut highest = vec![LaneStarts::default(); lanes];
        for at in &in_use {
            if let Some(lane) = highest.get_mut(usize::from(at.lane)) {
                match at.keychain {
                    Keychain::Receive => lane.receive = lane.receive.max(at.position),
                    Keychain::Change => lane.change = lane.change.max(at.position),
                }
            }
        }
        let mut status = P2mrDeviceStatus::default();
        for row in &rows {
            match row.state {
                ACCEPTED => status.accepted.push(AcceptedRecord {
                    seat: row.seat,
                    epoch: row.epoch,
                    device: row.record.device.0,
                    starts: row.record.starts.clone(),
                    own: row.own,
                    far_ahead: row.record.far_ahead(&highest),
                }),
                CONFLICTING => status.conflicts.push((row.seat, row.epoch)),
                _ => {}
            }
        }
        let mut statement = self
            .connection
            .prepare("SELECT seat, reason FROM alarm ORDER BY seat")?;
        let alarms =
            statement.query_map([], |row| Ok((row.get::<_, u8>(0)?, row.get::<_, i64>(1)?)))?;
        for alarm in alarms {
            let (seat, reason) = alarm?;
            status.compromised.push((
                seat,
                if reason == 1 {
                    Compromise::ConflictingRecords
                } else {
                    Compromise::ForeignRecord
                },
            ));
        }
        status.read_only = self.read_only()?;
        status.sweep_wanted = self.meta(SWEEP_WANTED)? == Some(1);
        status.record_wanted = self.record_wanted()?;
        Ok(status)
    }
}

/// Accept every waiting record that now follows its seat's chain, refuse every one that never
/// can, and keep second valid records for accepted epochs as conflicts. Repeats until nothing
/// changes, so records may arrive in any order.
fn settle(store: &P2mrStore, seats: &Seats<'_>, my_seat: u8) -> Result<(), LedgerError> {
    let drawn: BTreeSet<[u8; 20]> = store.drawn()?.into_iter().map(|(d, _, _)| d).collect();
    // A restored seat, before it announces its new device id, takes its own seat's earlier
    // records (from its recovery file or the relays) as its history. Its keys sign
    // statelessly only, as every key it did not draw.
    let restoring = store.record_wanted()? == Some(NewDevice::Restore);
    loop {
        let rows = store.record_rows(seats.setup)?;
        let mut chains: Vec<Vec<DeviceRecord>> = (0..seats.bindings.len() as u8)
            .map(|seat| seats.offer(seat).into_iter().collect())
            .collect();
        let mut keys = seats.keys();
        for row in rows.iter().filter(|row| row.state == ACCEPTED) {
            keys.insert(row.record.static_key);
            if let Some(chain) = chains.get_mut(usize::from(row.seat)) {
                chain.push(row.record.clone());
            }
        }
        let devices: Vec<DeviceId> = chains.iter().flatten().map(|r| r.device).collect();
        let mut changed = false;
        for row in rows.iter().filter(|row| row.state == WAITING) {
            let Some(chain) = chains.get(usize::from(row.seat)) else {
                store.drop_record(row)?;
                changed = true;
                continue;
            };
            let Some(last) = chain.last() else {
                store.drop_record(row)?;
                changed = true;
                continue;
            };
            if row.epoch <= last.epoch {
                // A second record for an accepted epoch: a conflict if it, too, would have
                // followed the seat's previous record; otherwise nothing.
                let previous = row.epoch.checked_sub(1).and_then(|e| chain.get(e as usize));
                let accepted = chain.get(row.epoch as usize);
                let others: Vec<DeviceId> = devices
                    .iter()
                    .copied()
                    .filter(|d| Some(*d) != accepted.map(|r| r.device))
                    .collect();
                let valid = previous.is_some_and(|previous| {
                    row.record.accept_after(previous, &others).is_ok()
                        && (!keys.contains(&row.record.static_key)
                            || accepted.map(|r| r.static_key) == Some(row.record.static_key))
                });
                if valid {
                    store.set_record_state(row, CONFLICTING)?;
                    store.raise_alarm(row.seat, Compromise::ConflictingRecords)?;
                } else {
                    store.drop_record(row)?;
                }
                changed = true;
            } else if row.epoch == last.epoch + 1 {
                let valid = row.record.accept_after(last, &devices).is_ok()
                    && !keys.contains(&row.record.static_key);
                if valid {
                    store.set_record_state(row, ACCEPTED)?;
                    if row.seat == my_seat
                        && !row.own
                        && !restoring
                        && !drawn.contains(&row.record.device.0)
                    {
                        // Someone holding this member's words wrote it.
                        store.raise_alarm(row.seat, Compromise::ForeignRecord)?;
                        store.set_meta(READ_ONLY, 1)?;
                    }
                } else {
                    store.drop_record(row)?;
                }
                changed = true;
                // The chains changed: judge the rest against them.
                break;
            }
        }
        if !changed {
            return Ok(());
        }
    }
}

/// Take one record received from any member.
pub(crate) fn intake(
    store: &P2mrStore,
    seats: &Seats<'_>,
    my_seat: u8,
    bytes: &[u8],
) -> Result<RecordIntake, LedgerError> {
    // The seat follows the version byte and the setup id.
    let Some(seat) = bytes.get(33).copied() else {
        return Ok(RecordIntake::Refused);
    };
    let Some(identity) = seats.identity(seat) else {
        return Ok(RecordIntake::Refused);
    };
    // A record published again is the same bytes: known without checking its signature.
    let held: bool = store.connection.query_row(
        "SELECT EXISTS (SELECT 1 FROM record WHERE seat = ?1 AND bytes = ?2)",
        params![seat, bytes],
        |row| row.get(0),
    )?;
    if held {
        return Ok(RecordIntake::Duplicate);
    }
    let Ok(record) = DeviceRecord::open(bytes, seats.bindings.len(), &identity) else {
        return Ok(RecordIntake::Refused);
    };
    if record.setup_id != seats.setup || record.seat != seat || record.epoch == 0 {
        return Ok(RecordIntake::Refused);
    }
    if store.record_state(&record)?.is_some() {
        return Ok(RecordIntake::Duplicate);
    }
    let waiting: i64 =
        store
            .connection
            .query_row("SELECT COUNT(*) FROM record WHERE state = 0", [], |row| {
                row.get(0)
            })?;
    if waiting as usize >= MAX_WAITING {
        return Err(LedgerError::Capacity);
    }
    store.insert_record(&record, bytes, false)?;
    settle(store, seats, my_seat)?;
    Ok(match store.record_state(&record)? {
        Some(ACCEPTED) => RecordIntake::Accepted,
        Some(CONFLICTING) => RecordIntake::Conflict,
        Some(_) => RecordIntake::Waiting,
        None => RecordIntake::Refused,
    })
}

/// The table's receive position (design §6.8): the newest position in lane 0's receive
/// keychain where a member's key changed, 0 when the table forms.
pub(crate) fn receive_position(records: &[DeviceRecord]) -> u32 {
    records
        .iter()
        .filter_map(|record| record.starts.first())
        .map(|lane| lane.receive)
        .max()
        .unwrap_or(0)
}

/// Where a new key starts (spec §3; design round 7): beyond every position in use, never below
/// the seat's previous record, and in lane 0's receive keychain beyond the table's shown
/// receive address, which is in use as soon as it is shown.
pub(crate) fn start_positions(
    previous: &[LaneStarts],
    in_use: &[Coordinates],
    receive: u32,
) -> Vec<LaneStarts> {
    let mut starts = previous.to_vec();
    for at in in_use {
        if let Some(lane) = starts.get_mut(usize::from(at.lane)) {
            let next = at.position.saturating_add(1);
            match at.keychain {
                Keychain::Receive => lane.receive = lane.receive.max(next),
                Keychain::Change => lane.change = lane.change.max(next),
            }
        }
    }
    if let Some(lane) = starts.first_mut() {
        lane.receive = lane.receive.max(receive.saturating_add(1));
    }
    starts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_key_starts_beyond_every_position_in_use_and_never_lower() {
        let previous = vec![
            LaneStarts {
                receive: 3,
                change: 9,
            },
            LaneStarts::default(),
            LaneStarts::default(),
        ];
        let at = |keychain, lane, position| Coordinates {
            keychain,
            lane,
            position,
        };
        let starts = start_positions(
            &previous,
            &[
                at(Keychain::Change, 0, 4),
                at(Keychain::Change, 1, 6),
                at(Keychain::Receive, 2, 0),
            ],
            3,
        );
        assert_eq!(
            starts,
            vec![
                LaneStarts {
                    receive: 4,
                    change: 9
                },
                LaneStarts {
                    receive: 0,
                    change: 7
                },
                LaneStarts {
                    receive: 1,
                    change: 0
                },
            ]
        );
        assert_eq!(receive_position(&[]), 0);
    }
}
