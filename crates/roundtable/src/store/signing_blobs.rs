//! Bounded immutable signing evidence, owned by the existing history lease.
//! These files contain private material and never pass through diagnostic logs.
use super::{blob_format, orderings::LedgerError};
// Preserve internal callers while format values move out of the file adapter.
pub(crate) use super::blob_format::{BlobRef, Kind, CAPSULE_LIMIT, HEADER, REQUEST_LIMIT};
use crate::os::fs::File;
use crate::os::rfs::{self as fs, Mode, OFlags};
use crate::os::unix::MetadataExt;
use bitcoin::hashes::{sha256, Hash};
use std::{
    collections::BTreeMap,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
};

#[path = "signing_blobs_cleanup.rs"]
mod cleanup;
pub(crate) use cleanup::Cleanup;

#[path = "signing_manifest_read.rs"]
mod manifest_read;
pub(crate) use manifest_read::{DependencyFileCache, ManifestFileCache};

pub(crate) const QUOTA: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 8192;

/// One fresh accounting observation of the validated evidence tree. Execution
/// headers attribute storage charges only; readers still validate full bindings.
pub(crate) struct MeasuredUsage {
    pub bytes: u64,
    pub files: usize,
    pub by_execution: BTreeMap<[u8; 32], (u64, u64)>,
}

/// The two evidence ceilings a store is opened against.
///
/// Production always opens at [`Limits::PRODUCTION`], which is the constants
/// above. They exist as a value only so a test can reach the refusals a 256 MiB
/// quota and 8192 files would otherwise only admit by actually writing them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Limits {
    /// Total bytes, counted as allocated blocks, across objects and slots.
    pub quota: u64,
    /// Total files across objects and slots.
    pub files: usize,
}

impl Limits {
    /// The shipped ceilings, and the only ones production opens against.
    pub const PRODUCTION: Self = Self {
        quota: QUOTA,
        files: MAX_FILES,
    };
}
trait NativeKind {
    fn reserved(self) -> bool;
}
impl NativeKind for Kind {
    fn reserved(self) -> bool {
        matches!(
            self,
            Self::Result
                | Self::Application
                | Self::FixedManifest
                | Self::FixedEvidence
                | Self::FixedApproval
                | Self::FixedPublication
                | Self::FixedCompletion
                | Self::FixedCompletionPublication
                | Self::FixedProposerPlan
                | Self::FixedProposedManifest
                | Self::FixedProposerOriginals
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn every_reserved_kind_is_a_whole_number_of_preallocated_pages() {
        for &kind in Kind::ALL {
            if kind.reserved() {
                assert_eq!(kind.limit() % 4096, 0, "{kind:?}");
            }
        }
        assert!(
            Kind::FixedManifest.limit() >= crate::motion::sign_protocol::MAX_OBJECT_BYTES + HEADER
        );
        assert!(Kind::FixedApproval.limit() >= 8192 + HEADER);
    }
    fn root(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "roundtable-signing-blobs-{name}-{}",
            std::process::id()
        ))
    }
    #[test]
    fn full_request_reserved_completion_and_cold_reopen_validate_every_binding() {
        let path = root("maximum");
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        let body = vec![0x5a; REQUEST_LIMIT - HEADER];
        let (request, encoded) = blobs.encode([2; 32], Kind::Request, &body).unwrap();
        blobs.reserve([2; 32], encoded.len()).unwrap();
        assert!(blobs.usage().unwrap() >= (2 * CAPSULE_LIMIT) as u64);
        let measured = blobs.measured_usage_by_execution().unwrap();
        assert_eq!(measured.get(&[2; 32]).unwrap().1, 2);
        assert!(measured.get(&[2; 32]).unwrap().0 >= (2 * CAPSULE_LIMIT) as u64);
        let all = blobs.measured_usage().unwrap();
        assert_eq!(
            measured.values().map(|(bytes, _)| bytes).sum::<u64>(),
            all.bytes
        );
        assert_eq!(
            measured.values().map(|(_, files)| files).sum::<u64>(),
            all.files as u64
        );
        blobs.install(&request, &encoded).unwrap();
        let (result, encoded) = blobs.encode([2; 32], Kind::Result, &[7; 128]).unwrap();
        blobs.install(&result, &encoded).unwrap();
        drop(blobs);
        let reopened = Blobs::open(&path, [1; 32], false).unwrap();
        assert_eq!(reopened.read(&request).unwrap(), body);
        assert_eq!(reopened.read(&result).unwrap(), vec![7; 128]);
        let mut wrong = request.clone();
        wrong.execution = [3; 32];
        assert!(reopened.read(&wrong).is_err());
        assert!(Blobs::open(&path, [4; 32], false)
            .unwrap()
            .read(&request)
            .is_err());
        reopened.unlink_retired(&request).unwrap();
        assert!(reopened.read(&request).is_err());
        assert!(reopened.read(&result).is_ok());
        drop(reopened);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn a_request_or_capsule_one_byte_over_its_limit_is_refused_without_a_slot() {
        let path = root("one-past");
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        let empty = |name: &str| {
            crate::os::fs::read_dir(path.join(name))
                .unwrap()
                .next()
                .is_none()
        };
        // Each bound is reachable: a body that fills it encodes to exactly it.
        let (request, at_limit) = blobs
            .encode([2; 32], Kind::Request, &vec![0x5a; REQUEST_LIMIT - HEADER])
            .unwrap();
        assert_eq!(at_limit.len(), REQUEST_LIMIT);
        for kind in [Kind::Result, Kind::Application] {
            let (_, encoded) = blobs
                .encode([2; 32], kind, &vec![0x5a; CAPSULE_LIMIT - HEADER])
                .unwrap();
            assert_eq!(encoded.len(), CAPSULE_LIMIT);
        }
        // One byte past it is refused, and encoding never touched the store.
        assert!(matches!(
            blobs.encode([2; 32], Kind::Request, &vec![0; REQUEST_LIMIT - HEADER + 1]),
            Err(LedgerError::Capacity)
        ));
        for kind in [Kind::Result, Kind::Application] {
            assert!(matches!(
                blobs.encode([2; 32], kind, &vec![0; CAPSULE_LIMIT - HEADER + 1]),
                Err(LedgerError::Capacity)
            ));
        }
        // A reservation for an impossible request opens no slot to hold it.
        assert!(matches!(
            blobs.reserve([2; 32], REQUEST_LIMIT + 1),
            Err(LedgerError::Capacity)
        ));
        assert!(matches!(
            blobs.reserve([2; 32], HEADER - 1),
            Err(LedgerError::Capacity)
        ));
        assert!(empty("slots") && empty("objects"));
        assert_eq!(blobs.usage().unwrap(), 0);
        // Nor does an object one byte past the limit become one, even carrying a
        // reference that claims the limit.
        let mut oversized = at_limit.clone();
        oversized.push(0);
        assert!(matches!(
            blobs.install(&request, &oversized),
            Err(LedgerError::ContextMismatch)
        ));
        let mut claimed = request.clone();
        claimed.length += 1;
        assert!(matches!(
            blobs.install(&claimed, &oversized),
            Err(LedgerError::ContextMismatch)
        ));
        // Those two are also caught by the length binding. This one agrees with
        // itself in every other way the header commits to -- its body length,
        // its reference length and its digest all describe a body one byte past
        // the limit -- so the limit itself is the only rule left to refuse it.
        let body = vec![0x5a; REQUEST_LIMIT - HEADER + 1];
        let mut past = b"RTSB1".to_vec();
        past.extend([1; 32]);
        past.extend([2; 32]);
        past.push(Kind::Request as u8);
        past.extend((body.len() as u32).to_be_bytes());
        past.extend(&body);
        assert_eq!(past.len(), REQUEST_LIMIT + 1);
        let mut committed = b"Roundtable/SigningBlob".to_vec();
        committed.extend(&past);
        let consistent = BlobRef {
            history: [1; 32],
            execution: [2; 32],
            kind: Kind::Request,
            length: past.len() as u32,
            digest: sha256::Hash::hash(&committed).to_byte_array(),
        };
        assert!(matches!(
            blobs.install(&consistent, &past),
            Err(LedgerError::ContextMismatch)
        ));
        assert!(empty("slots") && empty("objects"));
        // The reservation and the request at the limit still succeed afterwards.
        blobs.reserve([2; 32], at_limit.len()).unwrap();
        blobs.install(&request, &at_limit).unwrap();
        assert_eq!(blobs.read(&request).unwrap().len(), REQUEST_LIMIT - HEADER);
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn expected_encoding_still_reads_and_refuses_changed_or_aliased_files() {
        let path = root("expected-encoding");
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        let body = [7; 128];
        let (reference, encoded) = blobs.encode([2; 32], Kind::Request, &body).unwrap();
        let expected =
            blob_format::ExpectedBlob::new([1; 32], [2; 32], Kind::Request, &body).unwrap();
        blobs.reserve([2; 32], encoded.len()).unwrap();
        blobs.install(&reference, &encoded).unwrap();
        let object = path.join("objects").join(hex(&reference.digest));
        blobs.matches(&reference, &expected).unwrap();
        assert!(Blobs::open(&path, [3; 32], false)
            .unwrap()
            .matches(&reference, &expected)
            .is_err());
        // A prior successful match cannot hide later replacement or damage.
        for position in [0, HEADER, encoded.len() - 1] {
            let mut changed = encoded.clone();
            changed[position] ^= 1;
            crate::os::fs::write(&object, changed).unwrap();
            assert!(blobs.matches(&reference, &expected).is_err());
        }
        crate::os::fs::write(&object, &encoded[..encoded.len() - 1]).unwrap();
        assert!(blobs.matches(&reference, &expected).is_err());
        let mut appended = encoded.clone();
        appended.push(0);
        crate::os::fs::write(&object, appended).unwrap();
        assert!(blobs.matches(&reference, &expected).is_err());
        crate::os::fs::write(&object, &encoded).unwrap();
        blobs.matches(&reference, &expected).unwrap();
        let alias = path.join("alias");
        crate::os::fs::hard_link(&object, &alias).unwrap();
        assert!(blobs.matches(&reference, &expected).is_err());
        crate::os::fs::remove_file(&alias).unwrap();
        crate::os::fs::rename(&object, &alias).unwrap();
        crate::os::unix::symlink(&alias, &object).unwrap();
        assert!(blobs.matches(&reference, &expected).is_err());
        crate::os::fs::remove_file(&object).unwrap();
        assert!(blobs.matches(&reference, &expected).is_err());
        crate::os::fs::rename(&alias, &object).unwrap();
        blobs.matches(&reference, &expected).unwrap();
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn corrupt_and_aliased_objects_are_never_reused() {
        let path = root("corrupt");
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        let (request, encoded) = blobs.encode([2; 32], Kind::Request, &[7; 128]).unwrap();
        blobs.reserve([2; 32], encoded.len()).unwrap();
        blobs.install(&request, &encoded).unwrap();
        let object = path.join("objects").join(hex(&request.digest));
        crate::os::fs::hard_link(&object, path.join("alias")).unwrap();
        assert!(blobs.read(&request).is_err());
        crate::os::fs::remove_file(path.join("alias")).unwrap();
        let mut changed = encoded;
        *changed.last_mut().unwrap() ^= 1;
        crate::os::fs::write(&object, &changed).unwrap();
        assert!(blobs.read(&request).is_err());
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn accounting_remeasures_files_and_keeps_unknown_headers_in_global_usage() {
        let path = root("fresh-accounting");
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        assert_eq!(blobs.measured_usage().unwrap().files, 0);
        blobs
            .reserve_owned([2; 32], &[Kind::FixedCompletion])
            .unwrap();
        let (reference, encoded) = blobs
            .encode([3; 32], Kind::FormationStage, b"retained evidence")
            .unwrap();
        blobs.install(&reference, &encoded).unwrap();
        let before = blobs.measured_usage().unwrap();
        assert_eq!(before.files, 2);
        assert_eq!(before.by_execution[&[2; 32]].1, 1);
        assert_eq!(before.by_execution[&[3; 32]].1, 1);

        // These files have valid storage shapes but cannot identify an owner:
        // a short header, a foreign history and an unrecognized format.
        let mut foreign = encoded.clone();
        foreign[5..37].fill(9);
        let mut unknown = encoded;
        unknown[0] = b'?';
        let mut added_bytes = 0;
        let mut added_names = Vec::new();
        for (index, bytes) in [b"short".to_vec(), foreign, unknown].iter().enumerate() {
            let name = hex(&[10 + index as u8; 32]);
            let mut file: File = fs::openat(
                &blobs.objects,
                &name,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
                Mode::from_raw_mode(0o600),
            )
            .unwrap()
            .into();
            file.write_all(bytes).unwrap();
            file.sync_all().unwrap();
            let meta = file.metadata().unwrap();
            added_bytes += meta.len().max(meta.blocks() * 512).max(512);
            added_names.push(name);
        }
        let after = blobs.measured_usage().unwrap();
        assert_eq!(after.files, before.files + 3);
        assert_eq!(after.bytes, before.bytes + added_bytes);
        assert_eq!(after.by_execution[&[0; 32]], (added_bytes, 3));
        assert_eq!(after.by_execution[&[2; 32]], before.by_execution[&[2; 32]]);
        assert_eq!(after.by_execution[&[3; 32]], before.by_execution[&[3; 32]]);
        assert_eq!(after.by_execution.len(), 3);
        assert_eq!(
            after
                .by_execution
                .values()
                .map(|usage| usage.0)
                .sum::<u64>(),
            after.bytes
        );
        assert_eq!(
            after
                .by_execution
                .values()
                .map(|usage| usage.1)
                .sum::<u64>(),
            after.files as u64
        );

        let alias = path.join("objects").join(hex(&[20; 32]));
        crate::os::fs::hard_link(path.join("objects").join(&added_names[0]), &alias).unwrap();
        assert!(matches!(
            blobs.measured_usage(),
            Err(LedgerError::ContextMismatch)
        ));
        crate::os::fs::remove_file(alias).unwrap();
        for name in added_names {
            crate::os::fs::remove_file(path.join("objects").join(name)).unwrap();
        }
        let restored = blobs.measured_usage().unwrap();
        assert_eq!(restored.bytes, before.bytes);
        assert_eq!(restored.files, before.files);
        assert_eq!(restored.by_execution, before.by_execution);
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
}
pub(crate) struct Blobs {
    root: File,
    objects: File,
    slots: File,
    history: [u8; 32],
    limits: Limits,
}
fn hex(id: &[u8; 32]) -> String {
    crate::socket::event::lower_hex(id)
}
fn slot(execution: &[u8; 32], kind: Kind) -> String {
    format!("{}.{}", hex(execution), kind as u8)
}
pub(super) fn format_error(error: blob_format::Error) -> LedgerError {
    match error {
        blob_format::Error::Capacity => LedgerError::Capacity,
        blob_format::Error::Binding => LedgerError::ContextMismatch,
    }
}
fn io<T>(result: std::io::Result<T>) -> Result<T, LedgerError> {
    result.map_err(|_| LedgerError::Io)
}
fn ordinary(file: &File, device: u64) -> Result<u64, LedgerError> {
    let stat = fs::fstat(file).map_err(|_| LedgerError::Io)?;
    ordinary_size(&stat, device)
}
fn ordinary_size(stat: &fs::Stat, device: u64) -> Result<u64, LedgerError> {
    if stat.st_mode as u32 & 0o170777 != 0o100600
        || stat.st_nlink != 1
        || stat.st_uid != crate::os::geteuid().as_raw()
        || stat.st_dev as u64 != device
    {
        return Err(LedgerError::ContextMismatch);
    }
    Ok((stat.st_size as u64).max((stat.st_blocks as u64).saturating_mul(512)))
}
fn directory(file: &File) -> Result<(), LedgerError> {
    let meta = io(file.metadata())?;
    if !meta.is_dir() || meta.uid() != crate::os::geteuid().as_raw() || meta.mode() & 0o777 != 0o700
    {
        return Err(LedgerError::ContextMismatch);
    }
    Ok(())
}
impl Blobs {
    /// `create` makes the evidence tree when it is absent. Preparation passes
    /// it on every call, because preparation is the only step allowed to bring
    /// the tree into existence and cannot know whether an earlier one already
    /// did; it is not a claim that no execution is journaled. Every other
    /// caller passes false, so a missing tree is a refusal there rather than a
    /// silently empty store.
    ///
    /// Opening checks the root and its two directories, not every file in
    /// them. The whole tree is checked by [`Blobs::usage`] when the ledger
    /// opens and before anything is written; a read checks the one file it
    /// reads.
    pub fn open(path: &Path, history: [u8; 32], create: bool) -> Result<Self, LedgerError> {
        Self::open_with_limits(path, history, create, Limits::PRODUCTION)
    }
    /// The same open, against ceilings the caller names. Crate-private, and
    /// production never names anything but [`Limits::PRODUCTION`].
    pub fn open_with_limits(
        path: &Path,
        history: [u8; 32],
        create: bool,
        limits: Limits,
    ) -> Result<Self, LedgerError> {
        if create {
            let parent = path.parent().ok_or(LedgerError::ContextMismatch)?;
            let name = path.file_name().ok_or(LedgerError::ContextMismatch)?;
            let parent: File = fs::open(
                parent,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| LedgerError::Io)?
            .into();
            match fs::mkdirat(&parent, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => io(parent.sync_all())?,
                Err(crate::os::Errno::EXIST) => {}
                Err(_) => return Err(LedgerError::Io),
            }
        }
        let root: File = fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| LedgerError::Io)?
        .into();
        directory(&root)?;
        let child = |name: &str| -> Result<File, LedgerError> {
            if create {
                match fs::mkdirat(&root, name, Mode::from_raw_mode(0o700)) {
                    Ok(()) => io(root.sync_all())?,
                    Err(crate::os::Errno::EXIST) => {}
                    Err(_) => return Err(LedgerError::Io),
                }
            }
            let file: File = fs::openat(
                &root,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| LedgerError::Io)?
            .into();
            directory(&file)?;
            if io(file.metadata())?.dev() != io(root.metadata())?.dev() {
                return Err(LedgerError::ContextMismatch);
            }
            Ok(file)
        };
        let objects = child("objects")?;
        let slots = child("slots")?;
        Ok(Self {
            root,
            objects,
            slots,
            history,
            limits,
        })
    }
    pub fn usage(&self) -> Result<u64, LedgerError> {
        self.scan_usage(None).map(|(bytes, _)| bytes)
    }

    /// Validate and count every file once. Optional attribution reads the same
    /// descriptor whose shape and allocation were checked in this walk. Nothing
    /// survives this call as a cached accounting result.
    fn scan_usage(
        &self,
        mut by_execution: Option<&mut BTreeMap<[u8; 32], (u64, u64)>>,
    ) -> Result<(u64, usize), LedgerError> {
        let device = io(self.root.metadata())?.dev();
        let mut usage = 0u64;
        let mut roots = fs::Dir::read_from(&self.root).map_err(|_| LedgerError::Io)?;
        let mut children = 0;
        for entry in &mut roots {
            let entry = entry.map_err(|_| LedgerError::Io)?;
            match entry.file_name().to_bytes() {
                b"." | b".." => {}
                b"objects" | b"slots" => children += 1,
                _ => return Err(LedgerError::ContextMismatch),
            }
        }
        if children != 2 {
            return Err(LedgerError::ContextMismatch);
        }
        for (name, handle) in [("objects", &self.objects), ("slots", &self.slots)] {
            directory(handle)?;
            let meta = io(handle.metadata())?;
            let linked = fs::statat(&self.root, name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| LedgerError::Io)?;
            if linked.st_ino != meta.ino()
                || linked.st_dev as u64 != meta.dev()
                || linked.st_mode as u32 & 0o170000 != 0o040000
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        let mut count = 0;
        for (dir, staging) in [(&self.objects, false), (&self.slots, true)] {
            let mut entries = fs::Dir::read_from(dir).map_err(|_| LedgerError::Io)?;
            for entry in &mut entries {
                let entry = entry.map_err(|_| LedgerError::Io)?;
                let name = entry.file_name();
                if name.to_bytes() == b"." || name.to_bytes() == b".." {
                    continue;
                }
                count += 1;
                if count > self.limits.files {
                    return Err(LedgerError::Capacity);
                }
                let bytes = name.to_bytes();
                let staging_kind = if staging {
                    bytes
                        .get(65..)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .and_then(|s| s.parse::<u8>().ok())
                        .and_then(Kind::decode)
                } else {
                    None
                };
                if (if staging {
                    !(66..=67).contains(&bytes.len())
                } else {
                    bytes.len() != 64
                }) || !bytes[..64]
                    .iter()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
                    || (staging
                        && (bytes[64] != b'.'
                            || staging_kind.is_none()
                            || bytes[65..]
                                != (staging_kind.unwrap() as u8).to_string().as_bytes()[..]))
                {
                    return Err(LedgerError::ContextMismatch);
                }
                // Only attributed installed objects need their contents. For
                // those, validate and charge the same descriptor we read.
                let mut file = None;
                let stat = if by_execution.is_some() && !staging {
                    let opened: File = fs::openat(
                        dir,
                        name,
                        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| LedgerError::Io)?
                    .into();
                    let stat = fs::fstat(&opened).map_err(|_| LedgerError::Io)?;
                    file = Some(opened);
                    stat
                } else {
                    fs::statat(dir, name, fs::AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|_| LedgerError::Io)?
                };
                let size = ordinary_size(&stat, device)?;
                let limit = staging_kind.map_or(REQUEST_LIMIT, Kind::limit);
                if stat.st_size as u64 > limit as u64 {
                    return Err(LedgerError::Capacity);
                }
                usage = usage
                    .checked_add(size.max(512))
                    .ok_or(LedgerError::Capacity)?;
                if usage > self.limits.quota {
                    return Err(LedgerError::Capacity);
                }
                if let Some(ref mut by_execution) = by_execution {
                    let execution = if staging {
                        let mut id = [0_u8; 32];
                        for (index, pair) in bytes[..64].chunks_exact(2).enumerate() {
                            id[index] = u8::from_str_radix(
                                std::str::from_utf8(pair)
                                    .map_err(|_| LedgerError::ContextMismatch)?,
                                16,
                            )
                            .map_err(|_| LedgerError::ContextMismatch)?;
                        }
                        id
                    } else {
                        let mut header = [0_u8; 69];
                        if file
                            .as_mut()
                            .ok_or(LedgerError::Io)?
                            .read_exact(&mut header)
                            .is_ok()
                            && &header[..5] == b"RTSB1"
                            && header[5..37] == self.history
                        {
                            header[37..69].try_into().map_err(|_| LedgerError::Io)?
                        } else {
                            [0; 32]
                        }
                    };
                    let item = by_execution.entry(execution).or_default();
                    item.0 = item
                        .0
                        .checked_add(size.max(512))
                        .ok_or(LedgerError::Capacity)?;
                    item.1 = item.1.checked_add(1).ok_or(LedgerError::Capacity)?;
                }
            }
        }
        Ok((usage, count))
    }

    /// Read current allocated bytes, file entries and execution charges in one
    /// validated walk, including slots and objects that predate admission
    /// tickets. An unreadable or foreign header receives a global-only charge.
    pub(crate) fn measured_usage(&self) -> Result<MeasuredUsage, LedgerError> {
        let mut by_execution = BTreeMap::new();
        let (bytes, files) = self.scan_usage(Some(&mut by_execution))?;
        Ok(MeasuredUsage {
            bytes,
            files,
            by_execution,
        })
    }

    /// Attribute allocated blocks to their immutable execution identity when
    /// one is available. An object with an unreadable header is assigned the
    /// zero identity (global-only charge), never discounted from aggregate use.
    pub(crate) fn measured_usage_by_execution(
        &self,
    ) -> Result<BTreeMap<[u8; 32], (u64, u64)>, LedgerError> {
        Ok(self.measured_usage()?.by_execution)
    }
    pub fn encode(
        &self,
        execution: [u8; 32],
        kind: Kind,
        body: &[u8],
    ) -> Result<(BlobRef, Vec<u8>), LedgerError> {
        blob_format::encode(self.history, execution, kind, body).map_err(format_error)
    }

    #[cfg(test)]
    pub fn reserve(&self, execution: [u8; 32], request_length: usize) -> Result<(), LedgerError> {
        if execution == [0; 32]
            || !(HEADER..=REQUEST_LIMIT).contains(&request_length)
            || self
                .usage()?
                .checked_add(request_length as u64 + (2 * CAPSULE_LIMIT + 12_288) as u64)
                .is_none_or(|size| size > self.limits.quota)
            || self.file_count()?.saturating_add(3) > self.limits.files
        {
            return Err(LedgerError::Capacity);
        }
        let mut created = Vec::new();
        let result = (|| {
            for kind in [Kind::Result, Kind::Application] {
                let name = slot(&execution, kind);
                let mut file: File = fs::openat(
                    &self.slots,
                    &name,
                    OFlags::WRONLY
                        | OFlags::NONBLOCK
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|_| LedgerError::Io)?
                .into();
                created.push(name);
                for _ in 0..CAPSULE_LIMIT / 4096 {
                    io(file.write_all(&[0xa5; 4096]))?;
                }
                io(file.sync_all())?;
                if io(file.metadata())?.blocks().saturating_mul(512) < CAPSULE_LIMIT as u64 {
                    return Err(LedgerError::Capacity);
                }
            }
            io(self.slots.sync_all())
        })();
        if result.is_err() {
            for name in created {
                fs::unlinkat(&self.slots, name, fs::AtFlags::empty())
                    .map_err(|_| LedgerError::ReopenRequired)?;
            }
            self.slots
                .sync_all()
                .map_err(|_| LedgerError::ReopenRequired)?;
        }
        result
    }
    /// Allocate every future capsule before its protected work can be released.
    /// Reservations are physical writes, not sparse-file or free-space promises.
    pub fn reserve_owned(&self, owner: [u8; 32], kinds: &[Kind]) -> Result<(), LedgerError> {
        if owner == [0; 32]
            || kinds.is_empty()
            || kinds.iter().any(|k| !k.reserved() || (*k as u8) < 4)
            || kinds
                .iter()
                .enumerate()
                .any(|(i, k)| kinds[..i].contains(k))
        {
            return Err(LedgerError::ContextMismatch);
        }
        let bytes = kinds
            .iter()
            .try_fold(0u64, |n, k| n.checked_add(k.limit() as u64 + 4096))
            .ok_or(LedgerError::Capacity)?;
        let (used, files) = self.scan_usage(None)?;
        if used
            .checked_add(bytes)
            .is_none_or(|n| n > self.limits.quota)
            || files.saturating_add(kinds.len()) > self.limits.files
        {
            return Err(LedgerError::Capacity);
        }
        let mut created = Vec::new();
        let result = (|| {
            for kind in kinds {
                let name = slot(&owner, *kind);
                let mut f: File = fs::openat(
                    &self.slots,
                    &name,
                    OFlags::WRONLY
                        | OFlags::NONBLOCK
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|_| LedgerError::Io)?
                .into();
                created.push(name);
                // Fill the entire reservation, including the final partial
                // chunk, without a browser filesystem call for every page.
                static FILL: [u8; 64 * 1024] = [0xa5; 64 * 1024];
                let mut remaining = kind.limit();
                while remaining != 0 {
                    let n = remaining.min(FILL.len());
                    io(f.write_all(&FILL[..n]))?;
                    remaining -= n;
                }
                io(f.sync_all())?;
                if io(f.metadata())?.blocks().saturating_mul(512) < kind.limit() as u64 {
                    return Err(LedgerError::Capacity);
                }
            }
            io(self.slots.sync_all())
        })();
        if result.is_err() {
            for name in created {
                fs::unlinkat(&self.slots, name, fs::AtFlags::empty())
                    .map_err(|_| LedgerError::ReopenRequired)?;
            }
            io(self.slots.sync_all())?;
        }
        result
    }

    /// The caller proves this reservation has never been assigned to signing
    /// work. Complete slots are reused; interrupted allocation is rebuilt.
    pub(crate) fn ensure_unused_owned(
        &self,
        owner: [u8; 32],
        kinds: &[Kind],
    ) -> Result<(), LedgerError> {
        let mut ready = true;
        for kind in kinds {
            match fs::openat(
                &self.slots,
                slot(&owner, *kind),
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => {
                    let file: File = fd.into();
                    ordinary(&file, io(self.root.metadata())?.dev())?;
                    let metadata = io(file.metadata())?;
                    ready &= metadata.len() == kind.limit() as u64
                        && metadata.blocks() * 512 >= kind.limit() as u64;
                }
                Err(crate::os::Errno::NOENT) => ready = false,
                Err(_) => return Err(LedgerError::Io),
            }
        }
        if ready {
            return Ok(());
        }
        // Only public, unreferenced bytes from an interrupted preparation can
        // exist for an unassigned owner. Never use this for an assigned plan.
        self.reset_unreferenced_owned(owner, kinds)
    }

    /// Reconstruct an unreferenced, independently verified public session
    /// capsule. Exact synced candidates are adopted; incomplete bytes can be
    /// rebuilt only while the caller proves no root/act owns this slot yet.
    pub(crate) fn install_public_preparation(
        &self,
        reference: &BlobRef,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        if !matches!(reference.kind, Kind::FixedManifest | Kind::FixedEvidence) {
            return Err(LedgerError::ContextMismatch);
        }
        if self.read(reference).is_ok() {
            return Ok(());
        }
        if self.read_candidate(reference, true).is_ok() {
            return self.adopt_slot(reference);
        }
        self.ensure_unused_owned(reference.execution, &[reference.kind])?;
        self.install(reference, bytes)
    }
    /// Rebuild a public or never-consumed reservation after an interrupted
    /// write. The caller must prove the complete journal has no reference for
    /// these owner/kind pairs. Never use this to recover a consumed nonce.
    pub fn reset_unreferenced_owned(
        &self,
        owner: [u8; 32],
        kinds: &[Kind],
    ) -> Result<(), LedgerError> {
        if kinds.iter().any(|k| (*k as u8) < 4 || !k.reserved()) {
            return Err(LedgerError::ContextMismatch);
        }
        // scan validates the complete tree before any unlink. Only an
        // installed, verified object for this owner can require removal here.
        for (reference, _) in self.scan(false, |id, kind| id == owner && kinds.contains(&kind))? {
            self.unlink_retired(&reference)?;
        }
        for kind in kinds {
            match fs::unlinkat(&self.slots, slot(&owner, *kind), fs::AtFlags::empty()) {
                Ok(()) | Err(crate::os::Errno::NOENT) => {}
                Err(_) => return Err(LedgerError::Io),
            }
        }
        io(self.slots.sync_all())?;
        self.reserve_owned(owner, kinds)
    }
    /// Recreate physical capacity for a verified *public* fixed completion or
    /// publication after its earlier proposal reservation was released. The
    /// caller supplies the full currently protected reference set from the
    /// journal. `replacing` may name missing old public objects that the caller
    /// has independently reverified from another exact source. This never
    /// unlinks a protected object or recreates private signing-plan capacity.
    pub fn ensure_unreferenced_public_slots(
        &self,
        owner: [u8; 32],
        kinds: &[Kind],
        protected: &[BlobRef],
        replacing: &[BlobRef],
    ) -> Result<(), LedgerError> {
        if owner == [0; 32]
            || kinds.is_empty()
            || kinds
                .iter()
                .enumerate()
                .any(|(i, kind)| kinds[..i].contains(kind))
            || kinds.iter().any(|kind| {
                !matches!(
                    kind,
                    Kind::FixedCompletion | Kind::FixedCompletionPublication
                )
            })
            || replacing.iter().any(|reference| {
                reference.execution != owner
                    || !matches!(
                        reference.kind,
                        Kind::FixedCompletion | Kind::FixedCompletionPublication
                    )
                    || !protected.contains(reference)
            })
            || replacing
                .iter()
                .enumerate()
                .any(|(i, reference)| replacing[..i].contains(reference))
        {
            return Err(LedgerError::ContextMismatch);
        }
        self.usage()?;
        // A staged exact result already referenced by the journal must be
        // adopted through its owner recovery path, never erased as scratch.
        if self.candidates()?.into_iter().any(|(reference, staged)| {
            staged
                && reference.execution == owner
                && kinds.contains(&reference.kind)
                && protected.contains(&reference)
        }) {
            return Err(LedgerError::ContextMismatch);
        }
        for reference in protected
            .iter()
            .filter(|reference| reference.execution == owner && kinds.contains(&reference.kind))
        {
            if replacing.contains(reference) {
                // A still-readable old completion should be adopted instead
                // of replaced with a different witness.
                if self.read(reference).is_ok() {
                    return Err(LedgerError::ContextMismatch);
                }
            } else {
                self.read(reference)?;
            }
        }
        // A slot is merely unconsumed physical capacity. Under the history
        // lease, any partial public-only write without a journal reference may
        // be replaced; immutable objects named above remain untouched.
        for kind in kinds {
            match fs::unlinkat(&self.slots, slot(&owner, *kind), fs::AtFlags::empty()) {
                Ok(()) | Err(crate::os::Errno::NOENT) => {}
                Err(_) => return Err(LedgerError::Io),
            }
        }
        io(self.slots.sync_all())?;
        self.reserve_owned(owner, kinds)
    }

    fn file_count(&self) -> Result<usize, LedgerError> {
        let mut count = 0;
        for dir in [&self.objects, &self.slots] {
            for entry in fs::Dir::read_from(dir).map_err(|_| LedgerError::Io)? {
                let entry = entry.map_err(|_| LedgerError::Io)?;
                if !matches!(entry.file_name().to_bytes(), b"." | b"..") {
                    count += 1;
                }
                if count > self.limits.files {
                    return Err(LedgerError::Capacity);
                }
            }
        }
        Ok(count)
    }
    /// Preserve a verified installed/staged original across repeated recovery
    /// crashes; only a still-unreferenced unusable slot may be reset.
    pub(crate) fn install_proposer_originals(
        &self,
        reference: &BlobRef,
        bytes: &[u8],
    ) -> Result<(), LedgerError> {
        if reference.kind != Kind::FixedProposerOriginals {
            return Err(LedgerError::ContextMismatch);
        }
        self.verify(reference, bytes)?;
        if self.read(reference).is_ok() {
            // A preceding process may have stopped after rename but before its
            // directory barriers. Establish them before referencing the object.
            io(self.slots.sync_all())?;
            io(self.objects.sync_all())?;
            return Ok(());
        }
        if self.read_candidate(reference, true).is_ok() {
            return self.adopt_slot(reference);
        }
        self.reset_unreferenced_owned(reference.execution, &[reference.kind])?;
        self.install(reference, bytes)
    }
    pub fn install(&self, reference: &BlobRef, bytes: &[u8]) -> Result<(), LedgerError> {
        self.verify(reference, bytes)?;
        match fs::statat(
            &self.objects,
            hex(&reference.digest),
            fs::AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(_) => {
                self.read(reference)?;
                return Ok(());
            }
            Err(crate::os::Errno::NOENT) => {}
            Err(_) => return Err(LedgerError::Io),
        }
        if !reference.kind.reserved()
            && (self.usage()?.saturating_add(bytes.len() as u64 + 4096) > self.limits.quota
                || self.file_count()? >= self.limits.files)
        {
            return Err(LedgerError::Capacity);
        }
        let flags = OFlags::WRONLY
            | OFlags::NONBLOCK
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | if !reference.kind.reserved() {
                OFlags::CREATE | OFlags::EXCL
            } else {
                OFlags::empty()
            };
        let name = slot(&reference.execution, reference.kind);
        let mut file: File = fs::openat(&self.slots, &name, flags, Mode::from_raw_mode(0o600))
            .map_err(|_| LedgerError::Io)?
            .into();
        ordinary(&file, io(self.root.metadata())?.dev())?;
        if reference.kind.reserved() && io(file.metadata())?.len() != reference.kind.limit() as u64
        {
            return Err(LedgerError::ContextMismatch);
        }
        io(file.seek(SeekFrom::Start(0)))?;
        io(file.write_all(bytes))?;
        io(file.set_len(bytes.len() as u64))?;
        #[cfg(any(test, feature = "test-support"))]
        if reference.kind == Kind::Request {
            crate::table::cut::Cut::AfterRequestWriteBeforeSync.reached();
        }
        io(file.sync_all())?;
        #[cfg(any(test, feature = "test-support"))]
        if reference.kind == Kind::Result {
            crate::table::cut::Cut::AfterSlotSyncBeforeRename.reached();
        }
        #[cfg(any(test, feature = "test-support"))]
        if reference.kind == Kind::FixedApproval {
            crate::table::cut::Cut::FixedApprovalSlotSynced.reached();
        }
        #[cfg(any(test, feature = "test-support"))]
        match reference.kind {
            Kind::FixedProposerOriginals => {
                crate::table::cut::Cut::FixedProposerOriginalsSlotSynced.reached()
            }
            Kind::FixedProposerPlan => {
                crate::table::cut::Cut::FixedProposerPlanSlotSynced.reached()
            }
            Kind::FixedProposedManifest => {
                crate::table::cut::Cut::FixedProposerSlotSynced.reached()
            }
            Kind::FixedManifest => crate::table::cut::Cut::FixedSessionManifestSlotSynced.reached(),
            Kind::FixedEvidence => crate::table::cut::Cut::FixedSessionEvidenceSlotSynced.reached(),
            _ => {}
        }
        match fs::renameat_with(
            &self.slots,
            &name,
            &self.objects,
            hex(&reference.digest),
            fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(crate::os::Errno::EXIST) => {
                self.read(reference)?;
                fs::unlinkat(&self.slots, &name, fs::AtFlags::empty())
                    .map_err(|_| LedgerError::Io)?;
            }
            Err(_) => return Err(LedgerError::Io),
        }
        io(self.slots.sync_all())?;
        io(self.objects.sync_all())?;
        #[cfg(any(test, feature = "test-support"))]
        if reference.kind == Kind::FixedApproval {
            crate::table::cut::Cut::FixedApprovalInstalled.reached();
        }
        #[cfg(any(test, feature = "test-support"))]
        if reference.kind == Kind::FixedPublication {
            crate::table::cut::Cut::FixedPublicationInstalled.reached();
        }
        Ok(())
    }
    pub fn read(&self, reference: &BlobRef) -> Result<Vec<u8>, LedgerError> {
        let bytes = self.read_bytes(reference)?;
        self.verify(reference, &bytes)?;
        Ok(bytes[HEADER..].to_vec())
    }
    /// The same current file checks and complete read as `read`; the expected
    /// encoding authenticates the observed bytes by exact equality instead.
    pub fn matches(
        &self,
        reference: &BlobRef,
        expected: &blob_format::ExpectedBlob,
    ) -> Result<(), LedgerError> {
        let bytes = self.read_bytes(reference)?;
        expected
            .verify_current(self.history, reference, &bytes)
            .map_err(format_error)
    }
    fn read_bytes(&self, reference: &BlobRef) -> Result<Vec<u8>, LedgerError> {
        if reference.length as usize > reference.kind.limit()
            || (reference.length as usize) < HEADER
        {
            return Err(LedgerError::Capacity);
        }
        let mut file: File = fs::openat(
            &self.objects,
            hex(&reference.digest),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| LedgerError::Io)?
        .into();
        ordinary(&file, io(self.root.metadata())?.dev())?;
        if io(file.metadata())?.len() != reference.length as u64 {
            return Err(LedgerError::ContextMismatch);
        }
        let mut bytes = vec![0; reference.length as usize];
        io(file.read_exact(&mut bytes))?;
        Ok(bytes)
    }
    fn verify(&self, reference: &BlobRef, bytes: &[u8]) -> Result<(), LedgerError> {
        blob_format::verify(self.history, reference, bytes).map_err(format_error)
    }
    /// Bounded candidates from both sides of the rename/reference crash cut.
    /// Only the execution owner may adopt them, after independent result checks.
    pub fn candidates(&self) -> Result<Vec<(BlobRef, bool)>, LedgerError> {
        self.scan(true, |_, _| true)
    }
    fn scan(
        &self,
        include_slots: bool,
        wanted: impl Fn([u8; 32], Kind) -> bool,
    ) -> Result<Vec<(BlobRef, bool)>, LedgerError> {
        self.usage()?;
        let mut candidates = Vec::new();
        for (dir, staging) in [(&self.objects, false), (&self.slots, true)] {
            if staging && !include_slots {
                continue;
            }
            for entry in fs::Dir::read_from(dir).map_err(|_| LedgerError::Io)? {
                let entry = entry.map_err(|_| LedgerError::Io)?;
                let name = entry.file_name();
                if matches!(name.to_bytes(), b"." | b"..") {
                    continue;
                }
                let mut file: File = fs::openat(
                    dir,
                    name,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| LedgerError::Io)?
                .into();
                ordinary(&file, io(self.root.metadata())?.dev())?;
                let mut bytes = Vec::new();
                io((&mut file).take(HEADER as u64).read_to_end(&mut bytes))?;
                let keep = bytes.len() == HEADER
                    && &bytes[..5] == b"RTSB1"
                    && Kind::decode(bytes[69]).is_some_and(|kind| {
                        <[u8; 32]>::try_from(&bytes[37..69]).is_ok_and(|e| wanted(e, kind))
                    });
                if !keep {
                    continue;
                }
                io((&mut file)
                    .take((REQUEST_LIMIT + 1 - HEADER) as u64)
                    .read_to_end(&mut bytes))?;
                let decoded = (|| {
                    if bytes.len() < HEADER || &bytes[..5] != b"RTSB1" {
                        return None;
                    }
                    let history = bytes[5..37].try_into().ok()?;
                    let execution = bytes[37..69].try_into().ok()?;
                    let kind = Kind::decode(bytes[69])?;
                    let length = HEADER
                        .checked_add(u32::from_be_bytes(bytes[70..74].try_into().ok()?) as usize)?;
                    if length > bytes.len() || length > kind.limit() {
                        return None;
                    }
                    // A reserved slot can still contain its original allocation
                    // padding after a completed write but before truncate.
                    if !staging && length != bytes.len() {
                        return None;
                    }
                    let mut committed = b"Roundtable/SigningBlob".to_vec();
                    committed.extend(&bytes[..length]);
                    let reference = BlobRef {
                        history,
                        execution,
                        kind,
                        length: length as u32,
                        digest: sha256::Hash::hash(&committed).to_byte_array(),
                    };
                    self.verify(&reference, &bytes[..length]).ok()?;
                    let expected = if staging {
                        slot(&execution, kind)
                    } else {
                        hex(&reference.digest)
                    };
                    if name.to_bytes() != expected.as_bytes() {
                        return None;
                    }
                    Some(reference)
                })();
                match decoded {
                    Some(reference) => candidates.push((reference, staging)),
                    None if staging => {} // unsealed bytes never prove no signing
                    // Content corruption is resolved against journal refs by
                    // its owner; a forged header must not take down all owners.
                    None => {}
                }
            }
        }
        Ok(candidates)
    }
    pub fn read_candidate(
        &self,
        reference: &BlobRef,
        staging: bool,
    ) -> Result<Vec<u8>, LedgerError> {
        if !staging {
            return self.read(reference);
        }
        if reference.length as usize > reference.kind.limit()
            || (reference.length as usize) < HEADER
        {
            return Err(LedgerError::Capacity);
        }
        let mut file: File = fs::openat(
            &self.slots,
            slot(&reference.execution, reference.kind),
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| LedgerError::Io)?
        .into();
        ordinary(&file, io(self.root.metadata())?.dev())?;
        let mut bytes = vec![0; reference.length as usize];
        io(file.read_exact(&mut bytes))?;
        self.verify(reference, &bytes)?;
        Ok(bytes[HEADER..].to_vec())
    }
    pub fn adopt_slot(&self, reference: &BlobRef) -> Result<(), LedgerError> {
        let body = self.read_candidate(reference, true)?;
        let (expected, bytes) = self.encode(reference.execution, reference.kind, &body)?;
        if expected != *reference {
            return Err(LedgerError::ContextMismatch);
        }
        // Complete or partially truncated slots are allowed only after recovery
        // has independently validated their contents and decided to adopt them.
        let name = slot(&reference.execution, reference.kind);
        let file: File = fs::openat(
            &self.slots,
            &name,
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| LedgerError::Io)?
        .into();
        ordinary(&file, io(self.root.metadata())?.dev())?;
        io(file.set_len(bytes.len() as u64))?;
        io(file.sync_all())?;
        match fs::renameat_with(
            &self.slots,
            &name,
            &self.objects,
            hex(&reference.digest),
            fs::RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {}
            Err(crate::os::Errno::EXIST) => {
                self.read(reference)?;
                fs::unlinkat(&self.slots, &name, fs::AtFlags::empty())
                    .map_err(|_| LedgerError::Io)?;
            }
            Err(_) => return Err(LedgerError::Io),
        }
        io(self.slots.sync_all())?;
        io(self.objects.sync_all())
    }
    /// Only an execution-owner decision proving these slots are no longer live
    /// authorizes cleanup. Never call merely because a proposal expired.
    ///
    /// The directory is flushed only when something was removed. A removal
    /// that a crash kept from being flushed can come back, and the owner's
    /// next sweep removes it again.
    pub fn remove_slots(&self, execution: [u8; 32]) -> Result<(), LedgerError> {
        let mut removed = false;
        for &kind in Kind::ALL {
            match fs::unlinkat(&self.slots, slot(&execution, kind), fs::AtFlags::empty()) {
                Ok(()) => removed = true,
                Err(crate::os::Errno::NOENT) => {}
                Err(_) => return Err(LedgerError::Io),
            }
        }
        if removed {
            io(self.slots.sync_all())?;
        }
        Ok(())
    }
    /// Only call after an authenticated RequestRetired record has been synced.
    pub fn unlink_retired(&self, reference: &BlobRef) -> Result<(), LedgerError> {
        if (reference.kind != Kind::Request && (reference.kind as u8) < 4)
            || reference.history != self.history
        {
            return Err(LedgerError::ContextMismatch);
        }
        match fs::unlinkat(&self.objects, hex(&reference.digest), fs::AtFlags::empty()) {
            Ok(()) => io(self.objects.sync_all()),
            Err(crate::os::Errno::NOENT) => Ok(()),
            Err(_) => Err(LedgerError::Io),
        }
    }
}

#[cfg(test)]
mod shape_tests {
    use super::*;
    #[test]
    fn root_entries_fifo_and_replaced_children_refuse_without_blocking() {
        let path = std::env::temp_dir().join(format!("rt-blob-shapes-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        crate::os::fs::write(path.join("unexpected"), b"x").unwrap();
        assert!(blobs.usage().is_err());
        crate::os::fs::remove_file(path.join("unexpected")).unwrap();
        let name = "01".repeat(32);
        assert!(std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(path.join("objects").join(&name))
            .status()
            .unwrap()
            .success());
        let start = crate::clock::Instant::now();
        assert!(blobs.usage().is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
        crate::os::fs::remove_file(path.join("objects").join(name)).unwrap();
        crate::os::fs::rename(path.join("objects"), path.join("old")).unwrap();
        crate::os::unix::symlink(path.join("old"), path.join("objects")).unwrap();
        assert!(blobs.usage().is_err());
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    /// A store whose ceilings are named here rather than shipped. Reaching the
    /// shipped 256 MiB and 8192 files by writing them would take a quarter of a
    /// gigabyte and eight thousand files per assertion; the refusal is the same
    /// comparison either way.
    fn limited(name: &str, quota: u64, files: usize) -> (std::path::PathBuf, Blobs) {
        let path = std::env::temp_dir().join(format!(
            "roundtable-signing-blobs-{name}-{}",
            std::process::id()
        ));
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open_with_limits(&path, [1; 32], true, Limits { quota, files })
            .expect("a limited store opens");
        (path, blobs)
    }
    #[test]
    fn fixed_completion_capacity_survives_unrelated_quota_exhaustion() {
        let kinds = [
            Kind::FixedManifest,
            Kind::FixedApproval,
            Kind::FixedCompletion,
            Kind::FixedCompletionPublication,
        ];
        let (path, blobs) = limited(
            "fixed-reserved",
            kinds.iter().map(|kind| kind.limit() as u64).sum::<u64>() + 128 * 1024,
            64,
        );
        for (i, kind) in kinds.iter().enumerate() {
            blobs.reserve_owned([i as u8 + 1; 32], &[*kind]).unwrap();
        }
        let mut filled = 0u8;
        loop {
            let (r, bytes) = blobs
                .encode([90; 32], Kind::FormationStage, &vec![filled; 4096])
                .unwrap();
            match blobs.install(&r, &bytes) {
                Ok(()) => {
                    filled = filled.checked_add(1).unwrap();
                }
                Err(LedgerError::Capacity) => break,
                Err(e) => panic!("unexpected quota failure: {e:?}"),
            }
        }
        assert!(filled > 0);
        for (i, kind) in kinds.iter().enumerate() {
            let body = vec![i as u8 + 1; kind.limit() - HEADER];
            let (r, bytes) = blobs.encode([i as u8 + 1; 32], *kind, &body).unwrap();
            blobs.install(&r, &bytes).unwrap();
            assert_eq!(blobs.read(&r).unwrap(), body);
        }
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn aggregate_allocated_bytes_refuse_a_new_reservation_and_leave_existing_objects_intact() {
        // Room for exactly one reservation: its request, both completion
        // capsules, and the directory slack a reservation is checked against.
        let quota = (2 * CAPSULE_LIMIT + 12_288 + 64 * 1024) as u64;
        let (path, blobs) = limited("aggregate-bytes", quota, MAX_FILES);
        let body = vec![7; 4096];
        let (first, bytes) = blobs.encode([1; 32], Kind::Request, &body).unwrap();
        blobs.reserve([1; 32], bytes.len()).unwrap();
        blobs.install(&first, &bytes).unwrap();
        // What is spent is what is allocated, not what was written: the two
        // reserved capsules hold 256 KiB of blocks each and are empty of bytes.
        assert!(blobs.usage().unwrap() >= 2 * CAPSULE_LIMIT as u64);
        let (_, second) = blobs.encode([2; 32], Kind::Request, &body).unwrap();
        assert_eq!(
            blobs.reserve([2; 32], second.len()),
            Err(LedgerError::Capacity)
        );
        // The refusal is not a cleanup: the object already installed still
        // reads back its own bytes, and no slot was opened for the refusal.
        assert_eq!(blobs.read(&first).unwrap(), body);
        for kind in [Kind::Result, Kind::Application] {
            assert!(!path.join("slots").join(slot(&[2; 32], kind)).exists());
        }
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn file_count_limit_refuses_before_creating_a_slot() {
        // Three files is exactly one reservation: a request and two capsules.
        let (path, blobs) = limited("file-count", QUOTA, 3);
        let (first, bytes) = blobs.encode([1; 32], Kind::Request, b"a request").unwrap();
        blobs.reserve([1; 32], bytes.len()).unwrap();
        blobs.install(&first, &bytes).unwrap();
        assert_eq!(
            blobs.reserve([2; 32], bytes.len()),
            Err(LedgerError::Capacity)
        );
        // Before, not during: a refusal that had opened the first capsule would
        // leave a slot nothing owns and count it against the next reservation.
        let slots = crate::os::fs::read_dir(path.join("slots"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            slots,
            [
                slot(&[1; 32], Kind::Result),
                slot(&[1; 32], Kind::Application)
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(blobs.read(&first).unwrap(), b"a request");
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn failed_second_reservation_removes_only_the_new_first_slot() {
        let path = std::env::temp_dir().join(format!("rt-blob-reservation-{}", std::process::id()));
        let _ = crate::os::fs::remove_dir_all(&path);
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        let preexisting = slot(&[2; 32], Kind::Application);
        let mut file: File = fs::openat(
            &blobs.slots,
            &preexisting,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o600),
        )
        .unwrap()
        .into();
        file.write_all(b"keep").unwrap();
        file.sync_all().unwrap();
        assert!(blobs.reserve([2; 32], 128).is_err());
        assert!(!path
            .join("slots")
            .join(slot(&[2; 32], Kind::Result))
            .exists());
        assert_eq!(
            crate::os::fs::read(path.join("slots").join(preexisting)).unwrap(),
            b"keep"
        );
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn public_reacquisition_keeps_witness_and_refuses_signing_material() {
        let (path, blobs) = limited("public-reacquire", QUOTA, MAX_FILES);
        let owner = [4; 32];
        blobs
            .reserve_owned(owner, &[Kind::FixedCompletion])
            .unwrap();
        let (reference, encoded) = blobs
            .encode(owner, Kind::FixedCompletion, b"first witness")
            .unwrap();
        blobs.install(&reference, &encoded).unwrap();
        blobs
            .ensure_unreferenced_public_slots(
                owner,
                &[Kind::FixedCompletion],
                &[reference.clone()],
                &[],
            )
            .unwrap();
        assert_eq!(blobs.read(&reference).unwrap(), b"first witness");
        assert!(path
            .join("slots")
            .join(slot(&owner, Kind::FixedCompletion))
            .exists());
        assert_eq!(
            blobs.ensure_unreferenced_public_slots(
                owner,
                &[Kind::FixedManifest],
                &[reference],
                &[]
            ),
            Err(LedgerError::ContextMismatch),
        );
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
}
