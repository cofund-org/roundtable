//! Authenticated restart recipe for importing a public archive into one private home.
use super::*;

pub(super) const RECIPE_FILE: &str = "restore-recipe.v3";
/// A recipe holds one archive: up to the Post-quantum type's own 1 MiB file limit; every other
/// archive stays within `MAX_ATTACHMENT_BYTES`, which `prepare` and `read` check by kind.
pub(super) const MAX_RECIPE_BYTES: usize =
    larger(MAX_ATTACHMENT_BYTES, app_files::MAX_P2MR_FILE_BYTES) + 8192;

const fn larger(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

mod bridge;
mod jobs;
pub use bridge::*;
pub(super) use jobs::Job;

// The existing synchronous FFI remains a compatibility wait on the same retained
// job. The application will adopt poll/cancel through its installation owner.
pub(super) fn install(
    home: PathBuf,
    custody: Custody,
    wrapped: &[u8],
    now: u64,
    resuming: bool,
) -> Result<Arc<BrowserTableSession>, BrowserError> {
    Job::new(
        home,
        custody,
        wrapped.to_vec(),
        now,
        resuming,
        crate::wallet::network_runtime::ExecutionToken::new(None),
    )?
    .wait()
}

/// Identify the wallet for a fresh restore before a new home is installed. The
/// full archive and seat validation runs without invoking its installation closure.

pub fn browser_recovery_wallet_id(
    runtime_custody_file_descriptor: i32,
    archive_file_descriptor: i32,
    expected_network: BrowserNetwork,
) -> Result<String, BrowserError> {
    let custody = Custody::from_fd(runtime_custody_file_descriptor)?;
    let archive = read_attachment(archive_file_descriptor)?;
    let validated = validate(&custody, &archive, false)?;
    if mobile_network(validated.context.identity.network)? != expected_network {
        return Err(invalid(
            "the recovery file belongs to a different Bitcoin network",
        ));
    }
    Ok(hex(&validated.context.identity.wallet_id))
}

type RestoreParticipant =
    Box<dyn FnOnce(&StoreLayout, u64) -> Result<Participant, BrowserError> + Send>;
pub(super) struct ValidatedArchive {
    pub(super) context: SessionContext,
    pub(super) participant: RestoreParticipant,
}

fn validate(
    custody: &Custody,
    wrapped: &[u8],
    resuming: bool,
) -> Result<ValidatedArchive, BrowserError> {
    if frost::is_recovery(wrapped) {
        return frost::validate_restore(custody, wrapped);
    }
    // A Post-quantum recovery file is not encrypted: its Agreement and device records are
    // public, each authenticated by its own signatures (`docs/p2mr-multisig-spec.md` §6).
    let p2mr = app_files::is_p2mr_recovery(wrapped);
    let archive_bytes = if p2mr {
        Zeroizing::new(
            crate::wallet::p2mr_tracking::decode_recovery_file(wrapped, None)
                .map_err(|_| invalid("recovery file is unreadable"))?
                .agreement,
        )
    } else {
        Zeroizing::new(recovery::unwrap(&custody, wrapped).map_err(|error| {
            if resuming {
                invalid("saved recovery recipe is inconsistent")
            } else {
                error
            }
        })?)
    };
    let archive = roundtable::table::negotiation::PublicArchive::decode(&archive_bytes)
        .map_err(core_error)?
        .into_wire();
    let (chain, configuration) = match &archive {
        Wire::Agreement {
            intent,
            configuration,
            ..
        } => (
            intent.intent().map_err(core_error)?.chain.clone(),
            configuration.clone(),
        ),
        _ => return Err(invalid("recovery file is not a table archive")),
    };
    let network = roundtable::Network::from_negotiation_chain(&chain)
        .ok_or_else(|| invalid("unsupported Bitcoin network"))?;
    let mobile = mobile_network(network)?;
    let seal = custody.seal();
    let coordination = public_key(&seal);
    let seat = u8::try_from(
        configuration
            .members
            .iter()
            .position(|(claim, _)| claim.coordination == coordination)
            .ok_or_else(|| invalid("this phrase does not match the recovery file"))?,
    )
    .map_err(|_| invalid("this phrase does not match the recovery file"))?;
    let account = custody.account(mobile)?;
    let intent = archive.archive_intent().map_err(core_error)?;
    let context = SessionContext {
        identity: Identity {
            session_id: intent.id(),
            wallet_id: intent.wallet,
            network,
            members: usize::from(intent.members),
            threshold: u16::from(intent.threshold),
            my_slot: seat,
            table_created: 1,
        },
        relay_sets: RelaySets::new(
            intent.formation_routes.clone(),
            intent.wallet_routes.clone(),
        )
        .map_err(core_error)?,
        invitation: None,
        name: intent.name.clone(),
        initial_member_name: None,
        wallet_kind: match configuration.choice {
            Choice::P2wshHd if !p2mr => BrowserTableWalletKind::ScriptMultisig,
            Choice::Musig2Tally if !p2mr => BrowserTableWalletKind::Musig2,
            Choice::P2mrShrincs if p2mr => BrowserTableWalletKind::PostQuantum,
            _ => return Err(invalid("unsupported recovery wallet type")),
        },
    };
    if p2mr {
        // The file's network code must name the Agreement's chain.
        let code = match mobile {
            BrowserNetwork::Shrincsnet => roundtable_p2mr::NETWORK_SHRINCSNET,
            BrowserNetwork::Regtest => roundtable_p2mr::NETWORK_REGTEST,
            _ => return Err(invalid("unsupported Bitcoin network")),
        };
        crate::wallet::p2mr_tracking::decode_recovery_file(wrapped, Some(code))
            .map_err(|_| invalid("the recovery file belongs to a different Bitcoin network"))?;
    }
    // The seat's SHRINCS custody, attached before the restored seat first turns.
    let p2mr_custody = if p2mr {
        Some(seeded_custody::p2mr_custody(&custody.bytes)?)
    } else {
        None
    };
    Ok(ValidatedArchive {
        context,
        participant: Box::new(move |layout, now| {
            let mut participant =
                Participant::restore(layout, archive, seat, seal, account, chain, now)
                    .map_err(core_error)?;
            if let Some(custody) = p2mr_custody {
                match participant.enable_p2mr(custody, now) {
                    Ok(()) | Err(roundtable::table::negotiation::Error::Dependency) => {}
                    Err(error) => return Err(core_error(error)),
                }
            }
            Ok(participant)
        }),
    })
}

fn require_fresh_history(home: &Path) -> Result<(), BrowserError> {
    if entry_exists(&home.join(RECIPE_FILE))? {
        return Err(invalid("a saved restore must resume through open"));
    }
    for name in [table_home::FORMATION_STORE, table_home::MEMBER_STORE] {
        let layout = StoreLayout::beside(home, name);
        for path in [
            &layout.database,
            &layout.log,
            &layout.signing,
            &layout.lock,
            &home.join(format!("{name}.latchlog.ready")),
        ] {
            if entry_exists(path)? {
                return Err(invalid("restore requires a fresh local history"));
            }
        }
        // A rotated protected journal is history even when its legacy base
        // path has already been retired. Reject every reserved generation or
        // interrupted selector name before creating a new installation here.
        let reserved_prefix = format!("{name}.latchlog.");
        match crate::wallet::os::fs::read_dir(home) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|_| invalid("restore home is unavailable"))?;
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(&reserved_prefix)
                    {
                        return Err(invalid("restore requires a fresh local history"));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(invalid("restore home is unavailable")),
        }
    }
    Ok(())
}

fn entry_exists(path: &Path) -> Result<bool, BrowserError> {
    match crate::wallet::os::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(invalid("restore home is unavailable")),
    }
}

pub(super) fn context_exists(home: &Path) -> Result<bool, BrowserError> {
    entry_exists(&home.join(METADATA_FILE))
}

pub(super) fn validate_installed(
    custody: &Custody,
    wrapped: &[u8],
    context: &SessionContext,
) -> Result<(), BrowserError> {
    let raw = if frost::is_recovery(wrapped) {
        {
            frost::decode_recovery(wrapped)?.to_vec()
        }
    } else if app_files::is_p2mr_recovery(wrapped) {
        crate::wallet::p2mr_tracking::decode_recovery_file(wrapped, None)
            .map_err(|_| invalid("saved recovery recipe is inconsistent"))?
            .agreement
    } else {
        recovery::unwrap(custody, wrapped)
            .map_err(|_| invalid("saved recovery recipe is inconsistent"))?
    };
    let archive = Wire::decode(&raw).map_err(core_error)?;
    let intent = archive.archive_intent().map_err(core_error)?;
    let (configuration, expected_kind) = match &archive {
        Wire::Agreement { configuration, .. } => (
            configuration,
            match configuration.choice {
                Choice::P2wshHd => BrowserTableWalletKind::ScriptMultisig,
                Choice::Musig2Tally => BrowserTableWalletKind::Musig2,
                Choice::P2mrShrincs => BrowserTableWalletKind::PostQuantum,
                _ => return Err(invalid("saved restore wallet type is invalid")),
            },
        ),

        Wire::FrostAgreement { configuration, .. } => {
            (configuration, BrowserTableWalletKind::Frost)
        }
        _ => return Err(invalid("saved restore archive is invalid")),
    };
    let identity = &context.identity;
    if identity.session_id != intent.id()
        || identity.wallet_id != intent.wallet
        || identity.network.negotiation_chain() != intent.chain
        || identity.members != usize::from(intent.members)
        || identity.threshold != u16::from(intent.threshold)
        || context.relay_sets.formation() != intent.formation_routes
        || context.relay_sets.wallet() != intent.wallet_routes
        || context.wallet_kind != expected_kind
        || configuration
            .members
            .get(usize::from(identity.my_slot))
            .map(|(claim, _)| claim.coordination)
            != Some(public_key(&custody.seal()))
    {
        return Err(invalid(
            "saved recovery recipe differs from the installed table",
        ));
    }
    Ok(())
}

pub(super) fn prepare(
    home: &Path,
    custody: &Custody,
    wrapped: &[u8],
    context: &SessionContext,
    resuming: bool,
) -> Result<(), BrowserError> {
    // Reject unsupported local signer/context combinations before the recipe
    // commits this installation. The caller already validated the full archive.

    decode_context(&encode_context(context)?)?;
    if resuming {
        if read(home, custody)?.as_deref() != Some(wrapped) {
            return Err(invalid(
                "saved recovery recipe differs from the requested restore",
            ));
        }
        if entry_exists(&home.join(METADATA_FILE))? {
            compare_context(home, custody, context)?;
        }
        return Ok(());
    }
    if wrapped.is_empty() || wrapped.len() > app_files::bound_for(wrapped) {
        return Err(invalid("recovery archive exceeds its bound"));
    }
    let mut payload = minicbor::Encoder::new(Vec::new());
    payload
        .array(3)
        .and_then(|e| e.u8(1))
        .and_then(|e| e.bytes(home.as_os_str().as_encoded_bytes()))
        .and_then(|e| e.bytes(wrapped))
        .map_err(core_error)?;
    let payload = payload.into_writer();
    let tag = authenticate(custody, &payload);
    let mut envelope = minicbor::Encoder::new(Vec::new());
    envelope
        .array(2)
        .and_then(|e| e.bytes(&payload))
        .and_then(|e| e.bytes(&tag))
        .map_err(core_error)?;
    let envelope = envelope.into_writer();
    if envelope.len() > MAX_RECIPE_BYTES {
        return Err(invalid("recovery recipe exceeds its bound"));
    }
    let mut nonce = [0_u8; 12];
    roundtable::entropy::fill(&mut nonce).map_err(|_| invalid("system entropy is unavailable"))?;
    let temporary = home.join(format!(
        "{}{}.tmp",
        table_home::RECIPE_TEMP_PREFIX,
        hex(&nonce)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|_| invalid("restore recipe cannot be created"))?;
        file.write_all(&envelope)
            .and_then(|()| file.sync_all())
            .map_err(|_| invalid("restore recipe cannot be persisted"))?;
        rfs::renameat_with(
            rfs::CWD,
            &temporary,
            rfs::CWD,
            home.join(RECIPE_FILE),
            rfs::RenameFlags::NOREPLACE,
        )
        .map_err(|_| invalid("restore recipe already exists or cannot be published"))?;
        File::open(home)
            .and_then(|f| f.sync_all())
            .map_err(|_| invalid("restore directory cannot be persisted"))
    })();
    let _ = crate::wallet::os::fs::remove_file(temporary);
    result?;

    Ok(())
}

fn authenticate(custody: &Custody, payload: &[u8]) -> [u8; 32] {
    let key = Zeroizing::new(custody.derive(b"restore-recipe-v1"));
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(key.as_ref());
    engine.input(payload);
    hmac::Hmac::<sha256::Hash>::from_engine(engine).to_byte_array()
}

pub(super) fn read(home: &Path, custody: &Custody) -> Result<Option<Vec<u8>>, BrowserError> {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(rfs::OFlags::NOFOLLOW.bits()).map_err(core_error)?)
        .open(home.join(RECIPE_FILE))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid("restore recipe is unavailable")),
    };
    let metadata = file.metadata().map_err(core_error)?;
    if !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_RECIPE_BYTES as u64
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.uid() != crate::wallet::os::geteuid().as_raw()
    {
        return Err(invalid("restore recipe is not a private bounded file"));
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_RECIPE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(core_error)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid("restore recipe changed while reading"));
    }
    let mut decoder = minicbor::Decoder::new(&bytes);
    if decoder.array().map_err(core_error)? != Some(2) {
        return Err(invalid("restore recipe format is invalid"));
    }
    let payload = decoder.bytes().map_err(core_error)?;
    let tag = decoder.bytes().map_err(core_error)?;
    if decoder.position() != bytes.len() || tag != authenticate(custody, payload) {
        return Err(invalid("restore recipe authentication failed"));
    }
    let mut decoder = minicbor::Decoder::new(payload);
    if decoder.array().map_err(core_error)? != Some(3)
        || decoder.u8().map_err(core_error)? != 1
        || decoder.bytes().map_err(core_error)? != home.as_os_str().as_encoded_bytes()
    {
        return Err(invalid("restore recipe belongs to another home or version"));
    }
    let archive = decoder.bytes().map_err(core_error)?;
    if archive.is_empty()
        || archive.len() > app_files::bound_for(archive)
        || decoder.position() != payload.len()
    {
        return Err(invalid("restore recipe archive is invalid"));
    }
    Ok(Some(archive.to_vec()))
}

fn compare_context(
    home: &Path,
    custody: &Custody,
    context: &SessionContext,
) -> Result<(), BrowserError> {
    let saved = read_context(home, custody)?;
    if *encode_context(&saved)? != *encode_context(context)? {
        return Err(invalid("restore recipe differs from the installed context"));
    }
    Ok(())
}

pub(super) fn publish_context(
    home: &Path,
    custody: &Custody,
    context: &SessionContext,
) -> Result<(), BrowserError> {
    if entry_exists(&home.join(METADATA_FILE))? {
        compare_context(home, custody, context)
    } else {
        write_context(home, custody, context)
    }
}

pub(super) fn finish(home: &Path) {
    // Cleanup is optional after a usable session exists. A retained recipe is
    // authenticated and replayed idempotently on the next local open.

    if crate::wallet::os::fs::remove_file(home.join(RECIPE_FILE)).is_ok() {
        let _ = File::open(home).and_then(|f| f.sync_all());
    }
}

pub(super) fn from_descriptors(
    home_directory: String,
    runtime_custody_file_descriptor: i32,
    archive_file_descriptor: i32,
    current_time_seconds: u64,
    execution: crate::wallet::network_runtime::ExecutionToken,
) -> Result<Job, BrowserError> {
    execution.check()?;
    if current_time_seconds == 0 {
        return Err(invalid("creation time is unavailable"));
    }
    let home = private_home(&home_directory)?;
    if context_exists(&home)? {
        return Err(invalid("session home already has a table"));
    }
    let custody = Custody::from_fd(runtime_custody_file_descriptor)?;
    let wrapped = read_attachment(archive_file_descriptor)?;
    match file_kind::classify_for_restore(&wrapped) {
        file_kind::RoundtableUserFileKind::Invitation => return Err(file_kind::wrong_file(false)),
        file_kind::RoundtableUserFileKind::Unknown => {
            return Err(invalid("the recovery file could not be read"))
        }
        file_kind::RoundtableUserFileKind::Table => {}
    }
    Job::new(
        home,
        custody,
        wrapped.to_vec(),
        current_time_seconds,
        false,
        execution,
    )
}
