//! Bounded encrypted records under one OS writer lease. No wallet-key operations.

use super::*;
use roundtable::crypto::nip44::{self, ConversationKey};

pub(super) const MAX_RECORD_PLAINTEXT: usize = 48 * 1024;
const MAX_RECORD_FILE: u64 = 128 * 1024;
const TEMP: &str = "record.pending";
const HEADER: &str = "format";
const LEASE: &str = "decisions.lease";
const SCHEDULER: &str = "scheduler";

impl DecisionStore {
    /// Read-only recognition of a store folder for hosts (S16): the names and
    /// bounds this store writes, without taking its lease, creating or
    /// decrypting anything. An entry renamed while listing is skipped.
    pub(super) fn recognize(home: &Path, max_records: usize) -> bool {
        let owned = |m: &crate::wallet::os::fs::Metadata| {
            m.uid() == crate::wallet::os::geteuid().as_raw() && m.mode() & 0o077 == 0
        };
        let Ok(metadata) = crate::wallet::os::fs::symlink_metadata(home) else {
            return false;
        };
        if !metadata.is_dir() || !owned(&metadata) {
            return false;
        }
        let Ok(entries) = crate::wallet::os::fs::read_dir(home) else {
            return false;
        };
        for (count, entry) in entries.enumerate() {
            let Ok(entry) = entry else { return false };
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                return false;
            };
            let metadata = match crate::wallet::os::fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return false,
            };
            let known = name == LEASE
                || name == HEADER
                || name == TEMP
                || name == SCHEDULER
                || record_name(&name);
            let size = if name == LEASE {
                metadata.len() == 0
            } else {
                metadata.len() <= MAX_RECORD_FILE && (metadata.len() > 0 || name == TEMP)
            };
            if count >= max_records + 4
                || !known
                || !metadata.is_file()
                || !owned(&metadata)
                || metadata.nlink() != 1
                || !size
            {
                return false;
            }
        }
        true
    }
}

pub(super) struct DecisionStore {
    home: PathBuf,
    key: Zeroizing<[u8; 32]>,
    _lease: File,
    uncertain: bool,
    max_records: usize,
}

/// One original store lease survives each bounded inspection/init step. This
/// is native adapter state; it grants no invitation or signing authority.
pub(super) struct Opening {
    store: DecisionStore,
    format: Vec<u8>,
    phase: OpenPhase,
}
enum OpenPhase {
    Scan {
        entries: crate::wallet::os::fs::ReadDir,
        count: usize,
        has_records: bool,
    },
    Header {
        has_records: bool,
    },
    Cleanup,
}
pub(super) enum OpenStep {
    Pending(Opening),
    Ready(DecisionStore),
}
impl Opening {
    pub(super) fn step(mut self) -> Result<OpenStep, BrowserError> {
        self.store.require_certain()?;
        match self.phase {
            OpenPhase::Scan {
                mut entries,
                mut count,
                mut has_records,
            } => {
                if let Some(entry) = entries.next() {
                    let entry = entry.map_err(core_error)?;
                    count += 1;
                    if count > self.store.max_records + 4 {
                        return Err(invalid("invitation decision store is full"));
                    }
                    let name = entry.file_name().into_string().map_err(core_error)?;
                    if name == "formation-records" && self.store.max_records == 192 {
                        private_home(
                            self.store
                                .home
                                .join(&name)
                                .to_str()
                                .ok_or_else(|| invalid("invalid formation storage"))?,
                        )?;
                    } else if name != LEASE {
                        if name != HEADER
                            && name != TEMP
                            && name != SCHEDULER
                            && !record_name(&name)
                        {
                            return Err(invalid("invitation decision store has an unknown entry"));
                        }
                        let _ = self.store.read_file(&name)?;
                        has_records |= name != HEADER && name != TEMP;
                    }
                    self.phase = OpenPhase::Scan {
                        entries,
                        count,
                        has_records,
                    };
                } else {
                    self.phase = OpenPhase::Header { has_records };
                }
            }
            OpenPhase::Header { has_records } => {
                if self.store.exists(HEADER)? {
                    if self.store.read(HEADER)?.as_slice() != self.format {
                        return Err(invalid("invitation decision store format is invalid"));
                    }
                } else {
                    if has_records {
                        return Err(invalid("invitation decision store header is missing"));
                    }
                    self.store.remove_temporary()?;
                    self.store.write(HEADER, &self.format, false)?;
                }
                self.phase = OpenPhase::Cleanup;
            }
            OpenPhase::Cleanup => {
                self.store.remove_temporary()?;
                return Ok(OpenStep::Ready(self.store));
            }
        }
        Ok(OpenStep::Pending(self))
    }
}

impl DecisionStore {
    /// Derive only the existing encrypted command-store key. No file access;
    /// the scoped key remains native and is zeroized by its single worker.
    pub(super) fn commands_key(custody: &Custody, scope: &[u8]) -> Zeroizing<[u8; 32]> {
        let secret = custody.hmac_store_key();
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(secret.as_ref());
        engine.input(b"bitcoin-mdk/roundtable/command-outcomes/v1/");
        engine.input(scope);
        Zeroizing::new(hmac::Hmac::from_engine(engine).to_byte_array())
    }
    pub(super) fn open_commands_key(
        home: &str,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<Self, BrowserError> {
        Self::open_with_key(
            home,
            key,
            b"roundtable-command-outcomes-v1",
            table_home::MAX_COMMAND_RECORDS,
        )
    }
    pub(super) fn negotiation_layout(&self, id: &str) -> Result<StoreLayout, BrowserError> {
        self.require_certain()?;
        if !record_name(id) {
            return Err(invalid("invalid formation owner"));
        }
        use crate::wallet::os::unix::DirBuilderExt;
        let root = self.home.join("formation-records");
        for path in [&root, &root.join(id)] {
            match crate::wallet::os::fs::DirBuilder::new()
                .mode(0o700)
                .create(path)
            {
                Ok(()) => {
                    File::open(
                        path.parent()
                            .ok_or_else(|| invalid("formation parent missing"))?,
                    )
                    .and_then(|f| f.sync_all())
                    .map_err(core_error)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(core_error(e)),
            }
            private_home(
                path.to_str()
                    .ok_or_else(|| invalid("invalid formation directory"))?,
            )?;
        }
        let path = root.join(id);
        let path = path
            .to_str()
            .ok_or_else(|| invalid("formation storage path is invalid"))?;
        let home = private_home(path)?;
        Ok(StoreLayout::beside(&home, table_home::FORMATION_STORE))
    }

    fn open_with_key(
        home: &str,
        key: Zeroizing<[u8; 32]>,
        format: &[u8],
        max_records: usize,
    ) -> Result<Self, BrowserError> {
        let mut opening = Self::begin_with_key(home, key, format, max_records)?;
        loop {
            match opening.step()? {
                OpenStep::Pending(next) => opening = next,
                OpenStep::Ready(store) => return Ok(store),
            }
        }
    }
    pub(super) fn invitation_key(
        secret: &[u8; CUSTODY_BYTES],
        network: BrowserNetwork,
    ) -> Zeroizing<[u8; 32]> {
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(secret.as_ref());
        engine.input(b"Roundtable/InvitationDecisions/v1/");
        engine.input(&[u8::from(network != BrowserNetwork::Regtest)]);
        Zeroizing::new(hmac::Hmac::from_engine(engine).to_byte_array())
    }
    pub(super) fn begin_invitation_key(
        home: &str,
        key: Zeroizing<[u8; 32]>,
    ) -> Result<Opening, BrowserError> {
        Self::begin_with_key(home, key, b"roundtable-invitation-decisions-v1", 192)
    }
    fn begin_with_key(
        home: &str,
        key: Zeroizing<[u8; 32]>,
        format: &[u8],
        max_records: usize,
    ) -> Result<Opening, BrowserError> {
        let home = private_home(home)?;
        let lease = File::from(
            rfs::open(
                home.join(LEASE),
                rfs::OFlags::RDWR
                    | rfs::OFlags::NONBLOCK
                    | rfs::OFlags::CREATE
                    | rfs::OFlags::NOFOLLOW
                    | rfs::OFlags::CLOEXEC,
                rfs::Mode::from_raw_mode(0o600),
            )
            .map_err(core_error)?,
        );
        let stat = lease.metadata().map_err(core_error)?;
        if !stat.is_file()
            || stat.len() != 0
            || stat.nlink() != 1
            || stat.permissions().mode() & 0o077 != 0
            || stat.uid() != crate::wallet::os::geteuid().as_raw()
        {
            return Err(invalid("invitation decision lease is unsuitable"));
        }
        rfs::flock(&lease, rfs::FlockOperation::NonBlockingLockExclusive)
            .map_err(|_| invalid("invitation decision store is already open"))?;
        let store = Self {
            home,
            key,
            _lease: lease,
            uncertain: false,
            max_records,
        };
        let entries = crate::wallet::os::fs::read_dir(&store.home).map_err(core_error)?;
        Ok(Opening {
            store,
            format: format.to_vec(),
            phase: OpenPhase::Scan {
                entries,
                count: 0,
                has_records: false,
            },
        })
    }

    pub(super) fn id(&self, bytes: &[u8]) -> String {
        let mut engine = hmac::HmacEngine::<sha256::Hash>::new(self.key.as_ref());
        engine.input(b"record-id/");
        engine.input(bytes);
        hex(&hmac::Hmac::from_engine(engine).to_byte_array())
    }

    pub(super) fn names(&self) -> Result<Vec<String>, BrowserError> {
        self.require_certain()?;
        let mut names = Vec::new();
        for entry in crate::wallet::os::fs::read_dir(&self.home).map_err(core_error)? {
            let name = entry
                .map_err(core_error)?
                .file_name()
                .into_string()
                .map_err(core_error)?;
            if record_name(&name) {
                names.push(name);
            }
            if names.len() > self.max_records {
                return Err(invalid("invitation decision store is full"));
            }
        }
        names.sort();
        Ok(names)
    }

    pub(super) fn exists(&self, name: &str) -> Result<bool, BrowserError> {
        self.require_certain()?;
        // Path::exists hides I/O errors as absence. A caller uses this answer
        // to decide whether an operation was ever reserved, so only ENOENT in
        // the still-owned store may establish absence.
        match crate::wallet::os::fs::symlink_metadata(self.home.join(name)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.require_certain()?;
                Ok(false)
            }
            Err(error) => Err(core_error(error)),
        }
    }

    pub(super) fn read(&self, name: &str) -> Result<Zeroizing<Vec<u8>>, BrowserError> {
        self.require_certain()?;
        let ciphertext = self.read_file(name)?;
        let plain = Zeroizing::new(
            nip44::decrypt(&ConversationKey::from_bytes(*self.key), &ciphertext)
                .map_err(core_error)?,
        );
        if plain.len() > MAX_RECORD_PLAINTEXT {
            return Err(invalid("invitation decision record is oversized"));
        }
        let mut decoder = minicbor::Decoder::new(&plain);
        if decoder.array().map_err(core_error)? != Some(3)
            || decoder.u8().map_err(core_error)? != 1
            || decoder.str().map_err(core_error)? != name
        {
            return Err(invalid("invitation decision record identity differs"));
        }
        let payload = Zeroizing::new(decoder.bytes().map_err(core_error)?.to_vec());
        if decoder.position() != plain.len() {
            return Err(invalid("invitation decision record has trailing bytes"));
        }
        Ok(payload)
    }

    pub(super) fn write(
        &mut self,
        name: &str,
        payload: &[u8],
        replace: bool,
    ) -> Result<(), BrowserError> {
        self.require_certain()?;

        if name != HEADER && name != SCHEDULER && !record_name(name) {
            return Err(invalid("invalid decision record name"));
        }
        if record_name(name) && !self.exists(name)? && self.names()?.len() >= self.max_records {
            return Err(invalid("private record store is full"));
        }
        let mut encoder = minicbor::Encoder::new(Vec::new());
        encoder
            .array(3)
            .and_then(|e| e.u8(1))
            .and_then(|e| e.str(name))
            .and_then(|e| e.bytes(payload))
            .map_err(core_error)?;
        let plain = Zeroizing::new(encoder.into_writer());
        if plain.len() > MAX_RECORD_PLAINTEXT {
            return Err(invalid("invitation decision record is oversized"));
        }
        let mut nonce = [0; 32];
        roundtable::entropy::fill(&mut nonce).map_err(core_error)?;
        let ciphertext = nip44::encrypt(&ConversationKey::from_bytes(*self.key), &plain, &nonce)
            .map_err(core_error)?;
        if ciphertext.len() as u64 > MAX_RECORD_FILE {
            return Err(invalid("invitation decision ciphertext is oversized"));
        }
        let temporary = self.home.join(TEMP);
        let result = (|| {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temporary)
                .map_err(core_error)?;

            file.write_all(&ciphertext)
                .and_then(|()| file.sync_all())
                .map_err(core_error)?;

            if replace {
                // Authenticate the current target before replacing it.
                let _ = self.read(name)?;
                crate::wallet::os::fs::rename(&temporary, self.home.join(name))
                    .map_err(core_error)?;
            } else {
                rfs::renameat_with(
                    rfs::CWD,
                    &temporary,
                    rfs::CWD,
                    self.home.join(name),
                    rfs::RenameFlags::NOREPLACE,
                )
                .map_err(core_error)?;
            }

            File::open(&self.home)
                .and_then(|directory| directory.sync_all())
                .map_err(core_error)
        })();
        if result.is_err() {
            self.uncertain = true;
        }
        result
    }

    pub(super) fn require_certain(&self) -> Result<(), BrowserError> {
        if self.uncertain {
            return Err(invalid("invitation decision store requires reopening"));
        }
        // A cached owner must not read absence from an unavailable or replaced
        // directory, or write using the lease of a different directory. Keep
        // the path tied to the exact ordinary file this owner locked at open.
        let current =
            crate::wallet::os::fs::symlink_metadata(self.home.join(LEASE)).map_err(core_error)?;
        let held = self._lease.metadata().map_err(core_error)?;
        if !current.is_file()
            || current.dev() != held.dev()
            || current.ino() != held.ino()
            || current.nlink() != 1
            || current.len() != 0
            || current.permissions().mode() & 0o077 != 0
            || current.uid() != crate::wallet::os::geteuid().as_raw()
        {
            return Err(invalid("invitation decision store lease changed"));
        }
        Ok(())
    }

    fn read_file(&self, name: &str) -> Result<Vec<u8>, BrowserError> {
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags((rfs::OFlags::NOFOLLOW | rfs::OFlags::NONBLOCK).bits() as i32)
            .open(self.home.join(name))
            .map_err(core_error)?;
        let metadata = file.metadata().map_err(core_error)?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != crate::wallet::os::geteuid().as_raw()
            || metadata.permissions().mode() & 0o077 != 0
            || metadata.len() > MAX_RECORD_FILE
            || (metadata.len() == 0 && name != TEMP)
        {
            return Err(invalid(
                "invitation decision file is not private and bounded",
            ));
        }
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take(MAX_RECORD_FILE + 1)
            .read_to_end(&mut bytes)
            .map_err(core_error)?;
        if bytes.len() as u64 != metadata.len() {
            return Err(invalid("invitation decision file changed while reading"));
        }
        Ok(bytes)
    }

    fn remove_temporary(&self) -> Result<(), BrowserError> {
        if self.exists(TEMP)? {
            let _ = self.read_file(TEMP)?;
            crate::wallet::os::fs::remove_file(self.home.join(TEMP)).map_err(core_error)?;
            File::open(&self.home)
                .and_then(|directory| directory.sync_all())
                .map_err(core_error)?;
        }
        Ok(())
    }
}

fn record_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 66
        && matches!(&bytes[..2], b"d-" | b"o-")
        && bytes[2..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}
