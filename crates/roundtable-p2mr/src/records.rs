//! Device records, state checkpoints, reservations, the recovery file and the watch-only export
//! (spec §3, §5, §6).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use roundtable_shrincs as shrincs;

use crate::address::AddressSecret;
use crate::hashes::{hkdf_sha256_32, tagged};
use crate::keys::{
    AccountKey, DeviceId, IdentityKey, P2mrKey, SetupId, DEVICE_ID_SIZE, KEY_SIZE, STATIC_CAPACITY,
};
use crate::Error;

const DEVICE_TAG: &str = "RoundTable/P2MR/device/v3";
const CHECKPOINT_TAG: &str = "RoundTable/P2MR/checkpoint/v3";
const RESERVE_TAG: &str = "RoundTable/P2MR/reserve/v3";
const FINGERPRINT_TAG: &str = "RoundTable/P2MR/fingerprint/v3";

/// How far beyond the highest position seen a start position may be before a warning.
pub const GAP_LIMIT: u32 = 20;

/// For one lane: the first receive and change positions from which a new key is used.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct LaneStarts {
    /// The receive keychain's start.
    pub receive: u32,
    /// The change keychain's start.
    pub change: u32,
}

/// A device record's content (spec §3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceRecord {
    /// The table.
    pub setup_id: SetupId,
    /// The member's seat.
    pub seat: u8,
    /// One more than the seat's previous record; epoch 0 is the Offer.
    pub epoch: u32,
    /// The new device id.
    pub device: DeviceId,
    /// The new static key.
    pub static_key: P2mrKey,
    /// Start positions for every lane `0..n`.
    pub starts: Vec<LaneStarts>,
}

const RECORD_VERSION: u8 = 1;

impl DeviceRecord {
    /// The signed body.
    pub fn body(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(1 + 32 + 1 + 4 + DEVICE_ID_SIZE + KEY_SIZE + 8 * self.starts.len());
        out.push(RECORD_VERSION);
        out.extend_from_slice(&self.setup_id);
        out.push(self.seat);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.device.0);
        out.extend_from_slice(self.static_key.as_bytes());
        for lane in &self.starts {
            out.extend_from_slice(&lane.receive.to_be_bytes());
            out.extend_from_slice(&lane.change.to_be_bytes());
        }
        out
    }

    fn digest(&self) -> [u8; 32] {
        tagged(DEVICE_TAG, &[&self.body()])
    }

    /// Signs the record statelessly with the member's identity key. The wire form is the body
    /// followed by the 5,777-byte signature.
    pub fn sign(&self, identity: &IdentityKey) -> Result<Vec<u8>, Error> {
        let sig = shrincs::sign(
            &self.digest(),
            DEVICE_TAG.as_bytes(),
            identity.secret(),
            None,
            None,
        )
        .map_err(|_| Error::Signing)?;
        let mut out = self.body();
        out.extend_from_slice(&sig);
        Ok(out)
    }

    /// Parses a signed record for a table of `lanes` lanes and checks its signature against the
    /// seat's identity key and its static key's form. Acceptance against earlier records is
    /// [`DeviceRecord::accept_after`].
    pub fn open(bytes: &[u8], lanes: usize, identity: &P2mrKey) -> Result<Self, Error> {
        let body_len = 1 + 32 + 1 + 4 + DEVICE_ID_SIZE + KEY_SIZE + 8 * lanes;
        if bytes.len() != body_len + shrincs::STATELESS_SIGNATURE_SIZE || bytes[0] != RECORD_VERSION
        {
            return Err(Error::InvalidRecord);
        }
        let (body, sig) = bytes.split_at(body_len);
        let mut at = 1;
        let mut take = |n: usize| {
            let s = &body[at..at + n];
            at += n;
            s
        };
        let setup_id: SetupId = take(32).try_into().expect("32 bytes");
        let seat = take(1)[0];
        let epoch = u32::from_be_bytes(take(4).try_into().expect("4 bytes"));
        let device = DeviceId(take(DEVICE_ID_SIZE).try_into().expect("20 bytes"));
        let static_key = P2mrKey::from_slice(take(KEY_SIZE))?;
        let mut starts = Vec::with_capacity(lanes);
        for _ in 0..lanes {
            let receive = u32::from_be_bytes(take(4).try_into().expect("4 bytes"));
            let change = u32::from_be_bytes(take(4).try_into().expect("4 bytes"));
            starts.push(LaneStarts { receive, change });
        }
        let record = DeviceRecord {
            setup_id,
            seat,
            epoch,
            device,
            static_key,
            starts,
        };
        identity.check_identity()?;
        if !shrincs::verify(
            &record.digest(),
            sig,
            DEVICE_TAG.as_bytes(),
            &identity.shrincs(),
        ) {
            return Err(Error::InvalidRecord);
        }
        if shrincs::signature_kind(sig) != Some(shrincs::SignatureKind::Stateless) {
            return Err(Error::InvalidRecord);
        }
        record.static_key.check_static()?;
        Ok(record)
    }

    /// The acceptance rules that depend only on earlier records (spec §3): the next epoch, a
    /// device id never seen in the table, and start positions that never decrease. `previous`
    /// is the seat's last accepted record (for epoch 1, its starts are all zero).
    pub fn accept_after(
        &self,
        previous: &DeviceRecord,
        seen_devices: &[DeviceId],
    ) -> Result<(), Error> {
        if self.setup_id != previous.setup_id || self.seat != previous.seat {
            return Err(Error::InvalidRecord);
        }
        if previous.epoch.checked_add(1) != Some(self.epoch) {
            return Err(Error::InvalidRecord);
        }
        if seen_devices.contains(&self.device) || self.device == previous.device {
            return Err(Error::InvalidRecord);
        }
        if self.starts.len() != previous.starts.len() {
            return Err(Error::InvalidRecord);
        }
        let decreasing = self
            .starts
            .iter()
            .zip(&previous.starts)
            .any(|(new, old)| new.receive < old.receive || new.change < old.change);
        if decreasing {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    /// Whether a start position lies more than the gap limit beyond the highest position seen:
    /// a warning, not a rejection.
    pub fn far_ahead(&self, highest_seen: &[LaneStarts]) -> bool {
        self.starts.iter().zip(highest_seen).any(|(s, h)| {
            s.receive > h.receive.saturating_add(GAP_LIMIT)
                || s.change > h.change.saturating_add(GAP_LIMIT)
        })
    }
}

/// A static key's counter in a checkpoint.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Counter {
    /// The number of stateful signatures issued, 0 to 65,535.
    Issued(u16),
    /// Exhausted: recorded before the last position is used.
    Exhausted,
}

const EXHAUSTED: u32 = 0xFFFF_FFFF;

impl Counter {
    fn encode(self) -> u32 {
        match self {
            Counter::Issued(n) => u32::from(n),
            Counter::Exhausted => EXHAUSTED,
        }
    }

    fn decode(value: u32) -> Result<Self, Error> {
        match value {
            EXHAUSTED => Ok(Counter::Exhausted),
            n if u64::from(n) < STATIC_CAPACITY => Ok(Counter::Issued(n as u16)),
            _ => Err(Error::InvalidCheckpoint),
        }
    }
}

/// A state checkpoint's body (spec §5).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Checkpoint {
    /// The installation that wrote it.
    pub installation_nonce: [u8; 16],
    /// The sequence number.
    pub sequence: u64,
    /// The digest of the previous checkpoint, zero for the first.
    pub predecessor: [u8; 32],
    /// Each static key of this member, by device id, and its counter.
    pub entries: Vec<(DeviceId, Counter)>,
}

const CHECKPOINT_VERSION: u8 = 1;

impl Checkpoint {
    /// The plaintext body.
    pub fn body(&self) -> Result<Vec<u8>, Error> {
        let count = u8::try_from(self.entries.len()).map_err(|_| Error::InvalidCheckpoint)?;
        let mut out = Vec::with_capacity(1 + 16 + 8 + 32 + 1 + 24 * self.entries.len());
        out.push(CHECKPOINT_VERSION);
        out.extend_from_slice(&self.installation_nonce);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.predecessor);
        out.push(count);
        for (device, counter) in &self.entries {
            out.extend_from_slice(&device.0);
            out.extend_from_slice(&counter.encode().to_be_bytes());
        }
        Ok(out)
    }

    /// Parses a plaintext body, rejecting impossible counters.
    pub fn from_body(body: &[u8]) -> Result<Self, Error> {
        if body.len() < 58 || body[0] != CHECKPOINT_VERSION {
            return Err(Error::InvalidCheckpoint);
        }
        let count = usize::from(body[57]);
        if body.len() != 58 + 24 * count {
            return Err(Error::InvalidCheckpoint);
        }
        let mut entries = Vec::with_capacity(count);
        for chunk in body[58..].chunks_exact(24) {
            let device = DeviceId(chunk[..20].try_into().expect("20 bytes"));
            let counter =
                Counter::decode(u32::from_be_bytes(chunk[20..].try_into().expect("4 bytes")))?;
            entries.push((device, counter));
        }
        Ok(Checkpoint {
            installation_nonce: body[1..17].try_into().expect("16 bytes"),
            sequence: u64::from_be_bytes(body[17..25].try_into().expect("8 bytes")),
            predecessor: body[25..57].try_into().expect("32 bytes"),
            entries,
        })
    }

    /// The digest that the next checkpoint names as its predecessor.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        Ok(tagged(CHECKPOINT_TAG, &[&self.body()?]))
    }

    fn key(account: &AccountKey, setup_id: &SetupId, seat: u8, device: &DeviceId) -> [u8; 32] {
        hkdf_sha256_32(
            setup_id,
            account.bytes(),
            &[CHECKPOINT_TAG.as_bytes(), &[seat], &device.0],
        )
    }

    /// Encrypts the checkpoint: `nonce ‖ ChaCha20-Poly1305(body)`, associated data
    /// `setup id ‖ seat ‖ device id`. `nonce` must be fresh randomness.
    pub fn seal(
        &self,
        account: &AccountKey,
        setup_id: &SetupId,
        seat: u8,
        device: &DeviceId,
        nonce: [u8; 12],
    ) -> Result<Vec<u8>, Error> {
        let key = Self::key(account, setup_id, seat, device);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let aad = [&setup_id[..], &[seat], &device.0].concat();
        let body = self.body()?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::InvalidCheckpoint)?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// Decrypts and parses a sealed checkpoint.
    pub fn open(
        sealed: &[u8],
        account: &AccountKey,
        setup_id: &SetupId,
        seat: u8,
        device: &DeviceId,
    ) -> Result<Self, Error> {
        if sealed.len() < 12 + 16 {
            return Err(Error::InvalidCheckpoint);
        }
        let key = Self::key(account, setup_id, seat, device);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let aad = [&setup_id[..], &[seat], &device.0].concat();
        let body = cipher
            .decrypt(
                Nonce::from_slice(&sealed[..12]),
                Payload {
                    msg: &sealed[12..],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::InvalidCheckpoint)?;
        Self::from_body(&body)
    }
}

/// The value a reservation binds a position to: `tagged(reserve, setup id ‖ input index ‖ m)`.
pub fn reservation_tag(setup_id: &SetupId, input_index: u32, sighash: &[u8; 32]) -> [u8; 32] {
    tagged(
        RESERVE_TAG,
        &[setup_id, &input_index.to_be_bytes(), sighash],
    )
}

/// The configuration fingerprint as eight 11-bit indexes into the BIP-39 English word list.
pub fn fingerprint_word_indexes(configuration_id: &[u8; 32]) -> [u16; 8] {
    let f = tagged(FINGERPRINT_TAG, &[configuration_id]);
    let mut bits: u128 = 0;
    for byte in &f[..11] {
        bits = (bits << 8) | u128::from(*byte);
    }
    let mut out = [0u16; 8];
    for (i, word) in out.iter_mut().enumerate() {
        *word = ((bits >> (77 - 11 * i)) & 0x7FF) as u16;
    }
    out
}

/// The import limit of a recovery file.
pub const RECOVERY_FILE_LIMIT: usize = 1 << 20;
const RECOVERY_MAGIC: &[u8; 8] = b"RTBLPQ03";
const WATCH_ONLY_MAGIC: &[u8; 8] = b"RTBLPQW1";
const RECOVERY_VERSION: u8 = 1;

/// The recovery file (spec §6): the Agreement and every device record. Not encrypted.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RecoveryFile {
    /// The invitation context code of the network: 6 Shrincsnet, 3 regtest.
    pub network: u8,
    /// The rules version, 1.
    pub rules_version: u8,
    /// The encoded Agreement.
    pub agreement: Vec<u8>,
    /// The signed device records.
    pub records: Vec<Vec<u8>>,
}

impl RecoveryFile {
    /// Encodes the file.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        out.extend_from_slice(RECOVERY_MAGIC);
        out.push(RECOVERY_VERSION);
        out.push(self.network);
        out.push(self.rules_version);
        let len = u32::try_from(self.agreement.len()).map_err(|_| Error::InvalidFile)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.agreement);
        let count = u32::try_from(self.records.len()).map_err(|_| Error::InvalidFile)?;
        out.extend_from_slice(&count.to_be_bytes());
        for record in &self.records {
            let len = u32::try_from(record.len()).map_err(|_| Error::InvalidFile)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(record);
        }
        if out.len() > RECOVERY_FILE_LIMIT {
            return Err(Error::InvalidFile);
        }
        Ok(out)
    }

    /// Decodes a file, enforcing the 1 MiB limit and exact lengths.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > RECOVERY_FILE_LIMIT || bytes.len() < 19 || &bytes[..8] != RECOVERY_MAGIC {
            return Err(Error::InvalidFile);
        }
        if bytes[8] != RECOVERY_VERSION {
            return Err(Error::InvalidFile);
        }
        let mut at = 11;
        let mut read = |n: usize| -> Result<&[u8], Error> {
            let s = bytes.get(at..at + n).ok_or(Error::InvalidFile)?;
            at += n;
            Ok(s)
        };
        let len = u32::from_be_bytes(read(4)?.try_into().expect("4 bytes")) as usize;
        let agreement = read(len)?.to_vec();
        let count = u32::from_be_bytes(read(4)?.try_into().expect("4 bytes")) as usize;
        let mut records = Vec::new();
        for _ in 0..count {
            let len = u32::from_be_bytes(read(4)?.try_into().expect("4 bytes")) as usize;
            records.push(read(len)?.to_vec());
        }
        if at != bytes.len() {
            return Err(Error::InvalidFile);
        }
        Ok(RecoveryFile {
            network: bytes[9],
            rules_version: bytes[10],
            agreement,
            records,
        })
    }
}

/// The watch-only export: the recovery file and the address secret.
pub fn encode_watch_only(file: &RecoveryFile, secret: &AddressSecret) -> Result<Vec<u8>, Error> {
    let mut out = WATCH_ONLY_MAGIC.to_vec();
    out.extend_from_slice(&file.encode()?);
    out.extend_from_slice(&secret.to_bytes());
    Ok(out)
}

/// Parses a watch-only export.
pub fn decode_watch_only(bytes: &[u8]) -> Result<(RecoveryFile, AddressSecret), Error> {
    if bytes.len() < 8 + 32 || &bytes[..8] != WATCH_ONLY_MAGIC {
        return Err(Error::InvalidFile);
    }
    let (file, secret) = bytes[8..].split_at(bytes.len() - 8 - 32);
    let file = RecoveryFile::decode(file)?;
    Ok((
        file,
        AddressSecret::from_bytes(secret.try_into().expect("32 bytes")),
    ))
}
