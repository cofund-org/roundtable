//! Incremental native enumeration and exact unlinking. The caller holds the
//! original history lease and revalidates its protection read before each turn.
use super::*;
use roundtable_core::store::blob_cleanup::{
    Name, ObjectDigest, Protection, BYTES_PER_TURN, ENTRIES_PER_TURN,
};
use std::{collections::VecDeque, ffi::CString, task::Poll};

#[derive(Clone, Debug, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    length: u64,
    blocks: u64,
    mode: u32,
    uid: u32,
    links: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl Stamp {
    fn read(file: &File) -> Result<Self, LedgerError> {
        let m = io(file.metadata())?;
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            length: m.len(),
            blocks: m.blocks(),
            mode: m.mode(),
            uid: m.uid(),
            links: m.nlink(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}
struct Item {
    name: CString,
    logical: Name,
    stamp: Stamp,
}
struct Validation {
    directory: usize,
    entries: fs::Dir,
    items: VecDeque<Item>,
    usage: u64,
}
struct Hashing {
    item: Item,
    file: File,
    digest: ObjectDigest,
}

pub(crate) struct Cleanup {
    blobs: Blobs,
    directories: [Stamp; 2],
    validation: Option<Validation>,
    items: VecDeque<Item>,
    hashing: Option<Hashing>,
    failed: bool,
}
impl Blobs {
    /// Same tree/ownership shape as usage(), without traversing every leaf.
    fn cleanup_layout(&self) -> Result<(), LedgerError> {
        directory(&self.root)?;
        let mut children = 0;
        for entry in fs::Dir::read_from(&self.root).map_err(|_| LedgerError::Io)? {
            let entry = entry.map_err(|_| LedgerError::Io)?;
            match entry.file_name().to_bytes() {
                b"." | b".." => {}
                b"objects" | b"slots" => children += 1,
                _ => return Err(LedgerError::ContextMismatch),
            }
            if children > 2 {
                return Err(LedgerError::ContextMismatch);
            }
        }
        if children != 2 {
            return Err(LedgerError::ContextMismatch);
        }
        let device = io(self.root.metadata())?.dev();
        for (name, file) in [("objects", &self.objects), ("slots", &self.slots)] {
            directory(file)?;
            let m = io(file.metadata())?;
            let linked = fs::statat(&self.root, name, fs::AtFlags::SYMLINK_NOFOLLOW)
                .map_err(|_| LedgerError::Io)?;
            if m.dev() != device
                || linked.st_ino != m.ino()
                || linked.st_dev as u64 != m.dev()
                || linked.st_mode as u32 & 0o170000 != 0o040000
            {
                return Err(LedgerError::ContextMismatch);
            }
        }
        Ok(())
    }
    pub(crate) fn start_cleanup(self) -> Result<Cleanup, LedgerError> {
        self.cleanup_layout()?;
        let directories = [Stamp::read(&self.objects)?, Stamp::read(&self.slots)?];
        let entries = fs::Dir::read_from(&self.objects).map_err(|_| LedgerError::Io)?;
        Ok(Cleanup {
            blobs: self,
            directories,
            validation: Some(Validation {
                directory: 0,
                entries,
                items: VecDeque::new(),
                usage: 0,
            }),
            items: VecDeque::new(),
            hashing: None,
            failed: false,
        })
    }
}
impl Cleanup {
    fn directory(&self, staging: bool) -> &File {
        if staging {
            &self.blobs.slots
        } else {
            &self.blobs.objects
        }
    }
    fn check_directories(&self) -> Result<(), LedgerError> {
        self.blobs.cleanup_layout()?;
        if self.directories
            != [
                Stamp::read(&self.blobs.objects)?,
                Stamp::read(&self.blobs.slots)?,
            ]
        {
            return Err(LedgerError::StaleProposal);
        }
        Ok(())
    }
    fn open(&self, name: &CString, staging: bool) -> Result<File, LedgerError> {
        let file: File = fs::openat(
            self.directory(staging),
            name,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| LedgerError::Io)?
        .into();
        ordinary(&file, self.directories[0].device)?;
        Ok(file)
    }
    fn check_item(&self, item: &Item, file: &File) -> Result<(), LedgerError> {
        let staging = matches!(item.logical, Name::Slot { .. });
        ordinary(file, self.directories[0].device)?;
        if Stamp::read(file)? != item.stamp {
            return Err(LedgerError::StaleProposal);
        }
        let linked = fs::statat(
            self.directory(staging),
            &item.name,
            fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .map_err(|_| LedgerError::Io)?;
        if linked.st_ino != item.stamp.inode || linked.st_dev as u64 != item.stamp.device {
            return Err(LedgerError::StaleProposal);
        }
        Ok(())
    }
    fn remove(&mut self, item: &Item, file: &File) -> Result<(), LedgerError> {
        self.check_directories()?;
        self.check_item(item, file)?;
        let staging = matches!(item.logical, Name::Slot { .. });
        fs::unlinkat(self.directory(staging), &item.name, fs::AtFlags::empty())
            .map_err(|_| LedgerError::Io)?;
        io(self.directory(staging).sync_all())?;
        self.directories[usize::from(staging)] = Stamp::read(self.directory(staging))?;
        Ok(())
    }
    /// Each call bounds directory entries to sixteen, body hashing to 64 KiB, and
    /// at most one deletion/fsync. No deletion precedes complete shape/quota validation.
    pub(crate) fn step(&mut self, protection: &Protection) -> Result<Poll<()>, LedgerError> {
        if self.failed {
            return Err(LedgerError::ReopenRequired);
        }
        let result = self.step_inner(protection);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
    fn step_inner(&mut self, protection: &Protection) -> Result<Poll<()>, LedgerError> {
        self.check_directories()?;
        if let Some(mut scan) = self.validation.take() {
            for _ in 0..ENTRIES_PER_TURN {
                let Some(entry) = scan.entries.next() else {
                    if scan.directory == 0 {
                        scan.directory = 1;
                        scan.entries =
                            fs::Dir::read_from(&self.blobs.slots).map_err(|_| LedgerError::Io)?;
                        continue;
                    }
                    self.items = scan.items;
                    return Ok(Poll::Pending);
                };
                let entry = entry.map_err(|_| LedgerError::Io)?;
                if matches!(entry.file_name().to_bytes(), b"." | b"..") {
                    continue;
                }
                if scan.items.len() >= self.blobs.limits.files {
                    return Err(LedgerError::Capacity);
                }
                let name = entry.file_name().to_owned();
                let logical =
                    Name::decode(name.to_bytes(), scan.directory == 1).map_err(format_error)?;
                let file = self.open(&name, scan.directory == 1)?;
                let stamp = Stamp::read(&file)?;
                let limit = match logical {
                    Name::Object(_) => REQUEST_LIMIT,
                    Name::Slot { kind, .. } => kind.limit(),
                };
                if stamp.length > limit as u64 {
                    return Err(LedgerError::Capacity);
                }
                scan.usage = scan
                    .usage
                    .checked_add(stamp.length.max(stamp.blocks.saturating_mul(512)).max(512))
                    .ok_or(LedgerError::Capacity)?;
                if scan.usage > self.blobs.limits.quota {
                    return Err(LedgerError::Capacity);
                }
                scan.items.push_back(Item {
                    name,
                    logical,
                    stamp,
                });
            }
            self.validation = Some(scan);
            return Ok(Poll::Pending);
        }
        if let Some(mut hashing) = self.hashing.take() {
            self.check_item(&hashing.item, &hashing.file)?;
            let count = hashing.digest.remaining().min(BYTES_PER_TURN);
            let mut bytes = vec![0; count];
            io(hashing.file.read_exact(&mut bytes))?;
            hashing.digest.update(&bytes).map_err(format_error)?;
            if hashing.digest.remaining() == 0 {
                if hashing.digest.finish().is_some() {
                    self.remove(&hashing.item, &hashing.file)?;
                }
            } else {
                self.hashing = Some(hashing);
            }
            return Ok(Poll::Pending);
        }
        for _ in 0..ENTRIES_PER_TURN {
            let Some(item) = self.items.pop_front() else {
                return Ok(Poll::Ready(()));
            };
            match item.logical {
                Name::Slot { execution, .. } => {
                    if protection.protects(execution) {
                        continue;
                    }
                    let file = self.open(&item.name, true)?;
                    self.remove(&item, &file)?;
                    return Ok(Poll::Pending);
                }
                Name::Object(digest) => {
                    let mut file = self.open(&item.name, false)?;
                    self.check_item(&item, &file)?;
                    if item.stamp.length < HEADER as u64 {
                        continue;
                    }
                    let mut header = [0; HEADER];
                    io(file.read_exact(&mut header))?;
                    let Some(digest) =
                        ObjectDigest::new(self.blobs.history, digest, item.stamp.length, &header)
                    else {
                        continue;
                    };
                    if protection.protects(digest.execution()) {
                        continue;
                    }
                    self.hashing = Some(Hashing { item, file, digest });
                    return Ok(Poll::Pending);
                }
            }
        }
        Ok(Poll::Pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::BTreeSet, os::unix::fs::PermissionsExt};
    struct Tree(std::path::PathBuf);
    impl Tree {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "proof-cleanup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            crate::os::fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn blobs(&self) -> Blobs {
            Blobs::open(&self.0.join("blobs"), [1; 32], true).unwrap()
        }
        fn object(&self, r: &BlobRef) -> std::path::PathBuf {
            self.0.join("blobs/objects").join(hex(&r.digest))
        }
        fn files(&self) -> usize {
            ["objects", "slots"]
                .into_iter()
                .map(|dir| {
                    crate::os::fs::read_dir(self.0.join("blobs").join(dir))
                        .unwrap()
                        .count()
                })
                .sum()
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = crate::os::fs::remove_dir_all(&self.0);
        }
    }
    fn put(blobs: &Blobs, execution: u8, kind: Kind, body: &[u8]) -> BlobRef {
        let (r, bytes) = blobs.encode([execution; 32], kind, body).unwrap();
        blobs.install(&r, &bytes).unwrap();
        r
    }
    fn empty() -> Protection {
        Protection::new(BTreeSet::new())
    }

    #[test]
    fn proof_cleanup_native_preserves_every_live_owners_objects_and_slots() {
        let tree = Tree::new();
        let blobs = tree.blobs();
        let protected = put(&blobs, 2, Kind::FormationStage, &[4; 16]);
        let other_same_owner = put(&blobs, 2, Kind::FormationStage, &[5; 16]);
        let orphan = put(&blobs, 4, Kind::FormationStage, &[6; 16]);
        blobs.reserve([2; 32], HEADER + 1).unwrap();
        blobs.reserve([3; 32], HEADER + 1).unwrap();
        let protection = Protection::new(BTreeSet::from([[2; 32]]));
        let mut cleanup = blobs.start_cleanup().unwrap();
        let initial = tree.files();
        let mut before = initial;
        for turn in 0..100 {
            let validating = cleanup.validation.is_some();
            let status = cleanup.step(&protection).unwrap();
            let after = tree.files();
            assert!(before - after <= 1, "more than one unlink in a turn");
            if validating {
                assert_eq!(after, initial, "deletion before validation ended");
            }
            before = after;
            if status.is_ready() {
                break;
            }
            assert!(turn < 99);
        }
        for r in [&protected, &other_same_owner] {
            assert!(tree.object(r).exists());
        }
        assert!(!tree.object(&orphan).exists());
        assert!(tree
            .0
            .join("blobs/slots")
            .join(slot(&[2; 32], Kind::Application))
            .exists());
        assert!(!tree
            .0
            .join("blobs/slots")
            .join(slot(&[3; 32], Kind::Application))
            .exists());
    }
    #[test]
    fn proof_cleanup_native_streams_maximum_request_across_bounded_turns() {
        let tree = Tree::new();
        let blobs = tree.blobs();
        let r = put(&blobs, 2, Kind::Request, &vec![9; REQUEST_LIMIT - HEADER]);
        let mut cleanup = blobs.start_cleanup().unwrap();
        let mut turns = 0;
        loop {
            turns += 1;
            if cleanup.step(&empty()).unwrap().is_ready() {
                break;
            }
            assert!(turns < 200);
        }
        assert!(turns >= (REQUEST_LIMIT - HEADER).div_ceil(BYTES_PER_TURN));
        assert!(!tree.object(&r).exists());
    }
    #[test]
    fn proof_cleanup_native_validates_every_leaf_before_deleting_any_orphan() {
        let tree = Tree::new();
        let blobs = tree.blobs();
        let r = put(&blobs, 2, Kind::FormationStage, &[3]);
        let bad = tree.0.join("blobs/objects/not-canonical");
        crate::os::fs::write(&bad, b"bad").unwrap();
        crate::os::fs::set_permissions(&bad, crate::os::fs::Permissions::from_mode(0o600)).unwrap();
        let mut cleanup = blobs.start_cleanup().unwrap();
        assert!(cleanup.step(&empty()).is_err());
        assert_eq!(tree.files(), 2);
        assert!(tree.object(&r).exists());
        assert!(matches!(
            cleanup.step(&empty()),
            Err(LedgerError::ReopenRequired)
        ));
    }
    #[test]
    fn proof_cleanup_native_refuses_file_or_directory_changes_between_turns() {
        for directory_change in [false, true] {
            let tree = Tree::new();
            let blobs = tree.blobs();
            let r = put(&blobs, 2, Kind::FormationStage, &[3; 16]);
            let mut cleanup = blobs.start_cleanup().unwrap();
            while cleanup.validation.is_some() {
                assert!(cleanup.step(&empty()).unwrap().is_pending());
            }
            if directory_change {
                crate::os::fs::write(tree.0.join("blobs/objects/new"), b"new").unwrap();
            } else {
                let mut f = crate::os::fs::OpenOptions::new()
                    .write(true)
                    .open(tree.object(&r))
                    .unwrap();
                f.write_all(b"wrong").unwrap();
                f.sync_all().unwrap();
            }
            assert!(matches!(
                cleanup.step(&empty()),
                Err(LedgerError::StaleProposal)
            ));
            assert!(tree.object(&r).exists());
            assert!(matches!(
                cleanup.step(&empty()),
                Err(LedgerError::ReopenRequired)
            ));
        }
    }

    #[test]
    fn proof_cleanup_native_keeps_malformed_and_wrong_history_objects() {
        let tree = Tree::new();
        let blobs = tree.blobs();
        let malformed = put(&blobs, 2, Kind::FormationStage, &[3; 16]);
        let foreign = put(&blobs, 3, Kind::FormationStage, &[4; 16]);
        let orphan = put(&blobs, 4, Kind::FormationStage, &[5; 16]);
        for (r, offset) in [(&malformed, HEADER), (&foreign, 5)] {
            let path = tree.object(r);
            let mut bytes = crate::os::fs::read(&path).unwrap();
            bytes[offset] ^= 1;
            crate::os::fs::write(path, bytes).unwrap();
        }
        let mut cleanup = blobs.start_cleanup().unwrap();
        while cleanup.step(&empty()).unwrap().is_pending() {}
        assert!(tree.object(&malformed).exists());
        assert!(tree.object(&foreign).exists());
        assert!(!tree.object(&orphan).exists());
    }

    #[test]
    fn proof_cleanup_native_rejects_unsafe_shapes_and_quotas_before_deletion() {
        for case in [
            "symlink",
            "hardlink",
            "fifo",
            "mode",
            "file-count",
            "quota",
            "directory-swap",
        ] {
            let tree = Tree::new();
            let mut blobs = tree.blobs();
            let orphan = put(&blobs, 2, Kind::FormationStage, &[3; 16]);
            let bad = tree.0.join("blobs/objects").join("ab".repeat(32));
            match case {
                "symlink" => crate::os::unix::symlink(tree.object(&orphan), &bad).unwrap(),
                "hardlink" => crate::os::fs::hard_link(tree.object(&orphan), &bad).unwrap(),
                "fifo" => assert!(std::process::Command::new("mkfifo")
                    .arg("-m")
                    .arg("600")
                    .arg(&bad)
                    .status()
                    .unwrap()
                    .success()),
                "mode" => crate::os::fs::set_permissions(
                    tree.object(&orphan),
                    crate::os::fs::Permissions::from_mode(0o644),
                )
                .unwrap(),
                "file-count" => blobs.limits.files = 0,
                "quota" => blobs.limits.quota = 1,
                "directory-swap" => {
                    crate::os::fs::rename(tree.0.join("blobs/objects"), tree.0.join("old-objects"))
                        .unwrap();
                    crate::os::fs::create_dir(tree.0.join("blobs/objects")).unwrap();
                    crate::os::fs::set_permissions(
                        tree.0.join("blobs/objects"),
                        crate::os::fs::Permissions::from_mode(0o700),
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            if case == "directory-swap" {
                assert!(blobs.start_cleanup().is_err());
                assert!(tree
                    .0
                    .join("old-objects")
                    .join(hex(&orphan.digest))
                    .exists());
                continue;
            }
            let mut cleanup = blobs.start_cleanup().unwrap();
            loop {
                match cleanup.step(&empty()) {
                    Err(_) => break,
                    Ok(Poll::Pending) => {}
                    Ok(Poll::Ready(())) => panic!("accepted unsafe {case}"),
                }
            }
            assert!(
                tree.object(&orphan).exists(),
                "deleted before refusing {case}"
            );
            assert!(matches!(
                cleanup.step(&empty()),
                Err(LedgerError::ReopenRequired)
            ));
        }
    }
}
