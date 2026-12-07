//! The append-only latch log: the fence that catches a rolled-back database.
//!
//! # What this is for
//!
//! Exact approvals and final lifecycle decisions must survive a database
//! rollback. Backups can restore an otherwise consistent database from before
//! signing or declining. The protected journal therefore records immutable
//! authority, deadlines and final decisions outside the database, and the two
//! are cross-bound so an older database can be recognized and replayed.
//!
//! # The frame, and why each field is where it is
//!
//! ```text
//! magic (4) | frame length (4) | sequence (8) | predecessor (32) | payload length (2) | payload | digest (32)
//! ```
//!
//! The **frame length sits at a fixed early offset**, which is what makes a
//! torn tail provably short rather than merely unparsable: a frame that
//! declares 300 bytes and has 120 was interrupted, and a frame that has all 300
//! and fails its digest was corrupted. Those need opposite responses — repair
//! one, refuse the other — and a format that cannot tell them apart has to
//! choose wrong in one direction.
//!
//! The **whole payload is stored**, not a digest of it, so the log alone can
//! rebuild the state it protects. A log that could only verify would be useless
//! in the case it exists for, where the database is the thing that went
//! backwards.
//!
//! The **predecessor digest** chains the entries, so removing one from the
//! middle breaks every entry after it.
//!
//! And the digest is **tagged and bound to an install identity**, mixed in
//! rather than compared as a header field. A log from another install fails on
//! its first entry, and cannot be adopted by rewriting a plaintext identifier —
//! forging one means finding a preimage.
//!
//! # The one ambiguity, stated
//!
//! A single log cannot always tell an interrupted write from a corrupted
//! length field. The digest covers the length, so a length corrupted *within*
//! the bytes present is caught — but one corrupted to point past the end of the
//! file leaves nothing to check it against, and reads as a torn tail. The donor
//! this format comes from resolves that with a second mirrored log; a mirror
//! here would cost a second `fdatasync` on the ordering that is already the
//! tightest part of the barrier budget.
//!
//! What makes it acceptable is that the consequence is bounded, and it is worth
//! spelling out rather than trusting.
//!
//! Truncating that tail loses the last entry. Under F1 — a log append and
//! nothing else, before the signer runs — a lost `signing` entry means the
//! device redoes F1 and signs again, and the re-sign is byte-identical because
//! it signs the stored baseline deterministically. No second transaction
//! acquires an approval from that record: authorization remains exact to its txid.
//!
//! **That argument holds only while the torn frame is last.** As first written
//! it was not qualified, and a review showed the gap: if anything is appended
//! *after* a torn frame, truncating back to the proven boundary destroys a
//! fully written and synced entry for a *different* transaction, and the
//! re-sign argument says nothing about that one. The writer therefore repairs
//! the tear before it extends the log — see `orderings::Ledger::append_log` —
//! so a complete entry can never sit behind an incomplete one. The reasoning
//! above is sound given that invariant and unsound without it, which is worth
//! stating because the invariant lives in another module.
//!
//! A lost `signed` entry would be serious, and cannot happen quietly: F2 writes
//! the database in the same transaction, so a log shorter than the sequence the
//! database records fails closed on open. The fence is the two together, never
//! the log alone.
//!
//! What is tightened here: a tail whose sequence or predecessor is wrong is
//! corruption even when its length points past the end, because those fields
//! are present and checkable. Only a tail that is consistent as far as it goes
//! is treated as interrupted.

use bitcoin::hashes::{sha256, Hash, HashEngine};

/// Marks the start of a frame.
const FRAME_MAGIC: [u8; 4] = *b"MDKL";
/// Marks the start of the file.
const FILE_MAGIC: [u8; 8] = *b"MDKLATCH";

const DIGEST_BYTES: usize = 32;
/// magic + frame length + sequence + predecessor + payload length.
const FIXED_BODY_BYTES: usize = 4 + 4 + 8 + 32 + 2;
/// The file header: magic and a digest binding it to this install.
const HEADER_BYTES: usize = FILE_MAGIC.len() + DIGEST_BYTES;

const HEADER_TAG: &[u8] = b"MDK/LatchLog/Header/v1";
const ENTRY_TAG: &[u8] = b"MDK/LatchLog/Entry/v1";

/// Largest single payload.
pub use roundtable_core::limits::MAX_JOURNAL_PAYLOAD_BYTES as MAX_PAYLOAD_BYTES;
/// Largest log this implementation will read.
pub const MAX_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Why a log could not be read or extended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogError {
    /// A complete entry is wrong: bad magic, bad chain, bad digest, or a
    /// sequence out of order.
    ///
    /// Always fatal. Something that was fully written is not what it should
    /// be, which is corruption or substitution, and neither is recoverable by
    /// guessing.
    Corrupt,
    /// The header is missing, short, or belongs to another install.
    ForeignOrMissingHeader,
    /// The payload is larger than a latch entry may be.
    PayloadTooLarge,
    /// The log is larger than this implementation will read.
    TooLarge,
}

/// One entry, as read back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry {
    /// Its position in the chain, from one.
    pub sequence: u64,
    /// What it says.
    pub payload: Vec<u8>,
}

/// A log, parsed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedLog {
    /// Every complete, verified entry, in order.
    pub entries: Vec<Entry>,
    /// The digest the next entry must name as its predecessor.
    pub head: [u8; 32],
    /// Bytes of complete, verified log.
    ///
    /// A file longer than this ends in a torn frame, and truncating to exactly
    /// here is the only repair that is ever performed.
    pub clean_length: usize,
    /// Whether the file carried a partial frame after the last good entry.
    pub torn_tail: bool,
    /// Absolute sequence preceding the first entry in this file. Zero for the
    /// original uncheckpointed log.
    pub base_sequence: u64,
}

impl ParsedLog {
    /// The sequence the next entry will carry.
    #[must_use]
    pub fn next_sequence(&self) -> u64 {
        self.entries
            .last()
            .map_or_else(|| self.base_sequence + 1, |entry| entry.sequence + 1)
    }
}

/// The bytes a fresh log starts with.
#[must_use]
pub fn header(install: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_BYTES);
    bytes.extend_from_slice(&FILE_MAGIC);
    bytes.extend_from_slice(&digest(HEADER_TAG, install, &FILE_MAGIC));
    bytes
}

/// Encode one entry to append.
///
/// # Errors
///
/// [`LogError::PayloadTooLarge`] if the payload will not fit a frame.
pub fn encode(
    install: &[u8; 32],
    sequence: u64,
    predecessor: &[u8; 32],
    payload: &[u8],
) -> Result<Vec<u8>, LogError> {
    if payload.len() > MAX_PAYLOAD_BYTES {
        return Err(LogError::PayloadTooLarge);
    }
    let frame_length = u32::try_from(FIXED_BODY_BYTES + payload.len() + DIGEST_BYTES)
        .map_err(|_| LogError::PayloadTooLarge)?;

    let mut body = Vec::with_capacity(frame_length as usize);
    body.extend_from_slice(&FRAME_MAGIC);
    body.extend_from_slice(&frame_length.to_be_bytes());
    body.extend_from_slice(&sequence.to_be_bytes());
    body.extend_from_slice(predecessor);
    body.extend_from_slice(
        &u16::try_from(payload.len())
            .map_err(|_| LogError::PayloadTooLarge)?
            .to_be_bytes(),
    );
    body.extend_from_slice(payload);
    let entry_digest = digest(ENTRY_TAG, install, &body);
    body.extend_from_slice(&entry_digest);
    Ok(body)
}

/// Read a whole log.
///
/// # Errors
///
/// [`LogError::ForeignOrMissingHeader`] if the file does not belong to this
/// install, and [`LogError::Corrupt`] if any complete entry is wrong.
pub fn parse(bytes: &[u8], install: &[u8; 32]) -> Result<ParsedLog, LogError> {
    let expected_header = header(install);
    let initial_head: [u8; 32] = expected_header[FILE_MAGIC.len()..]
        .try_into()
        .expect("fixed header digest length");
    parse_from(bytes, install, &expected_header, 0, initial_head)
}

/// Parse a checkpoint generation's tail with an absolute base sequence and a
/// predecessor derived from its selected checkpoint. The caller must first
/// verify that the expected header and initial head are bound to that selected
/// checkpoint; this parser only verifies the frame chain itself.
///
/// # Errors
///
/// Returns [`LogError`] for an unsuitable header, overlarge file, or a bad
/// complete frame. Only a consistent strict-prefix final frame is repairable.
pub fn parse_from(
    bytes: &[u8],
    install: &[u8; 32],
    expected_header: &[u8],
    base_sequence: u64,
    initial_head: [u8; 32],
) -> Result<ParsedLog, LogError> {
    if bytes.len() > MAX_LOG_BYTES {
        return Err(LogError::TooLarge);
    }
    if base_sequence == u64::MAX
        || bytes.len() < expected_header.len()
        || bytes.get(..expected_header.len()) != Some(expected_header)
    {
        return Err(LogError::ForeignOrMissingHeader);
    }

    let mut entries = Vec::new();
    let mut head = initial_head;
    let mut at = expected_header.len();
    let mut torn_tail = false;

    while at < bytes.len() {
        let remaining = &bytes[at..];
        // Not enough to even read the length: a torn tail, provably.
        if remaining.len() < FIXED_BODY_BYTES {
            torn_tail = true;
            break;
        }
        if remaining[..4] != FRAME_MAGIC {
            return Err(LogError::Corrupt);
        }
        let frame_length =
            u32::from_be_bytes([remaining[4], remaining[5], remaining[6], remaining[7]]) as usize;
        // Bounded before it is used for anything. A length field is
        // attacker-reachable if the file is, and one claiming four gigabytes
        // must not reach an allocation.
        let admissible =
            FIXED_BODY_BYTES + DIGEST_BYTES..=FIXED_BODY_BYTES + MAX_PAYLOAD_BYTES + DIGEST_BYTES;
        if !admissible.contains(&frame_length) {
            return Err(LogError::Corrupt);
        }
        // The frame declares more than is here: either interrupted mid-write,
        // which a power cut legitimately leaves behind, or a length corrupted
        // to point past the end. Those are indistinguishable from the length
        // alone, so everything that IS present gets checked first — a tail
        // whose sequence or predecessor is already wrong is corruption, not an
        // interruption, whatever its length claims.
        if remaining.len() < frame_length {
            let sequence =
                u64::from_be_bytes(remaining[8..16].try_into().map_err(|_| LogError::Corrupt)?);
            let predecessor: [u8; 32] = remaining[16..48]
                .try_into()
                .map_err(|_| LogError::Corrupt)?;
            if sequence == u64::MAX
                || sequence
                    != entries
                        .last()
                        .map_or(base_sequence + 1, |entry: &Entry| entry.sequence + 1)
                || predecessor != head
            {
                return Err(LogError::Corrupt);
            }
            torn_tail = true;
            break;
        }

        let frame = &remaining[..frame_length];
        let sequence = u64::from_be_bytes(frame[8..16].try_into().map_err(|_| LogError::Corrupt)?);
        let predecessor: [u8; 32] = frame[16..48].try_into().map_err(|_| LogError::Corrupt)?;
        let payload_length = usize::from(u16::from_be_bytes([frame[48], frame[49]]));

        // Everything from here is a complete frame that is wrong, which is
        // never repairable: corruption or substitution, not interruption.
        if FIXED_BODY_BYTES + payload_length + DIGEST_BYTES != frame_length {
            return Err(LogError::Corrupt);
        }
        if sequence == u64::MAX
            || sequence
                != entries
                    .last()
                    .map_or(base_sequence + 1, |entry: &Entry| entry.sequence + 1)
        {
            return Err(LogError::Corrupt);
        }
        if predecessor != head {
            return Err(LogError::Corrupt);
        }
        let body = &frame[..frame_length - DIGEST_BYTES];
        let claimed = &frame[frame_length - DIGEST_BYTES..];
        let expected = digest(ENTRY_TAG, install, body);
        if claimed != expected {
            return Err(LogError::Corrupt);
        }

        entries.push(Entry {
            sequence,
            payload: frame[FIXED_BODY_BYTES..frame_length - DIGEST_BYTES].to_vec(),
        });
        head = expected;
        at += frame_length;
    }

    Ok(ParsedLog {
        entries,
        head,
        clean_length: at,
        torn_tail,
        base_sequence,
    })
}

/// Tagged, and bound to the install this log belongs to.
///
/// The identity is mixed into the digest rather than stored as a field, so a
/// log from elsewhere fails on its first entry and cannot be adopted by
/// rewriting a plaintext identifier.
fn digest(tag: &[u8], install: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let tag_hash = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag_hash.as_ref());
    engine.input(tag_hash.as_ref());
    engine.input(install);
    engine.input(body);
    sha256::Hash::from_engine(engine).to_byte_array()
}
