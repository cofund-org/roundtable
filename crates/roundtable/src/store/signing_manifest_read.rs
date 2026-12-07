//! Exact public file bytes, never a remembered observation of storage.
use super::{blob_format::ExpectedBlob, format_error, BlobRef, Blobs, Kind, LedgerError, HEADER};
use std::collections::VecDeque;

const ENTRIES: usize = 2;

/// One ledger opening retains at most two canonical public file encodings.
/// Every read still opens the current file and applies the original path,
/// owner, regular-file, single-link, length and complete-read checks. A hit
/// compares the entire protected reference, current history and all bytes.
///
/// Only fixed manifests and their public admission carriers are allowed. The
/// caller still resolves the current protected binding and validates its body,
/// context, consent and lifecycle. No file availability or authority is cached.
#[derive(Default)]
pub(crate) struct ManifestFileCache {
    entries: VecDeque<ExpectedBlob>,
}

/// Separate, bounded storage for two public dependency encodings. A hit still
/// reads the complete current file, with all the original native file guards,
/// and compares every byte and protected reference field. It never remembers
/// availability, consent, release, receipts or capacity across observations.
/// Keeping it separate prevents large dependency files from evicting manifests.
#[derive(Default)]
pub(crate) struct DependencyFileCache(ManifestFileCache);

impl DependencyFileCache {
    pub(crate) fn read(
        &mut self,
        blobs: &Blobs,
        reference: &BlobRef,
    ) -> Result<Vec<u8>, LedgerError> {
        self.0
            .read_allowed(blobs, reference, reference.kind == Kind::TallyDependencies)
    }
}

impl ManifestFileCache {
    pub(crate) fn read(
        &mut self,
        blobs: &Blobs,
        reference: &BlobRef,
    ) -> Result<Vec<u8>, LedgerError> {
        self.read_allowed(
            blobs,
            reference,
            matches!(
                reference.kind,
                Kind::FixedManifest | Kind::AdmissionEvidence
            ),
        )
    }

    fn read_allowed(
        &mut self,
        blobs: &Blobs,
        reference: &BlobRef,
        allowed: bool,
    ) -> Result<Vec<u8>, LedgerError> {
        let result = if allowed {
            self.current_read(blobs, reference)
        } else {
            Err(LedgerError::ContextMismatch)
        };
        if result.is_err() {
            self.entries.clear();
        }
        result
    }

    fn current_read(&mut self, blobs: &Blobs, reference: &BlobRef) -> Result<Vec<u8>, LedgerError> {
        // No metadata-only hit: this reads the complete current file every time.
        let bytes = blobs.read_bytes(reference)?;
        if let Some(position) = self.entries.iter().position(|e| e.reference() == reference) {
            self.entries[position]
                .verify_current(blobs.history, reference, &bytes)
                .map_err(format_error)?;
            let entry = self
                .entries
                .remove(position)
                .ok_or(LedgerError::ContextMismatch)?;
            self.entries.push_back(entry);
        } else {
            // The existing canonical encoder computes the digest on a miss.
            // Full equality also verifies every header field and the protected
            // reference; neither can be supplied independently to the cache.
            if self.entries.len() == ENTRIES {
                self.entries.pop_front();
            }
            let expected = ExpectedBlob::new(
                blobs.history,
                reference.execution,
                reference.kind,
                &bytes[HEADER..],
            )
            .map_err(format_error)?;
            expected
                .verify_current(blobs.history, reference, &bytes)
                .map_err(format_error)?;
            self.entries.push_back(expected);
        }
        // Return bytes from this read, not an earlier file observation.
        Ok(bytes[HEADER..].to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn setup(label: &str) -> (PathBuf, Blobs) {
        let path =
            std::env::temp_dir().join(format!("mdk-manifest-read-{label}-{}", std::process::id()));
        assert!(!path.exists());
        let blobs = Blobs::open(&path, [1; 32], true).unwrap();
        (path, blobs)
    }
    fn install(blobs: &Blobs, execution: u8, kind: Kind, body: &[u8]) -> (BlobRef, Vec<u8>) {
        let (reference, encoded) = blobs.encode([execution; 32], kind, body).unwrap();
        if kind == Kind::FixedManifest {
            blobs.reserve_owned([execution; 32], &[kind]).unwrap();
        }
        blobs.install(&reference, &encoded).unwrap();
        (reference, encoded)
    }

    #[test]
    fn manifest_file_cache_rechecks_current_bytes_and_native_file_guards() {
        for (label, kind) in [
            ("manifest", Kind::FixedManifest),
            ("admission", Kind::AdmissionEvidence),
        ] {
            let (path, blobs) = setup(label);
            let body = vec![7; 128];
            let (reference, encoded) = install(&blobs, 2, kind, &body);
            let object = path
                .join("objects")
                .join(super::super::hex(&reference.digest));
            let mut cache = ManifestFileCache::default();
            assert_eq!(
                cache.read(&blobs, &reference).unwrap(),
                blobs.read(&reference).unwrap()
            );
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            assert_eq!(cache.entries.len(), 1);
            for position in [0, 5, 37, 69, 70, HEADER, encoded.len() - 1] {
                assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
                let mut changed = encoded.clone();
                changed[position] ^= 1;
                crate::os::fs::write(&object, changed).unwrap();
                assert!(blobs.read(&reference).is_err());
                assert!(cache.read(&blobs, &reference).is_err());
                assert!(cache.entries.is_empty());
                crate::os::fs::write(&object, &encoded).unwrap();
            }
            for length in [encoded.len() - 1, encoded.len() + 1] {
                assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
                let mut changed = encoded.clone();
                changed.resize(length, 0);
                crate::os::fs::write(&object, changed).unwrap();
                assert!(cache.read(&blobs, &reference).is_err());
                crate::os::fs::write(&object, &encoded).unwrap();
            }
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            assert!(cache
                .read(&Blobs::open(&path, [9; 32], false).unwrap(), &reference)
                .is_err());
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            let alias = path.join("alias");
            crate::os::fs::hard_link(&object, &alias).unwrap();
            assert!(cache.read(&blobs, &reference).is_err());
            crate::os::fs::remove_file(&alias).unwrap();
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            crate::os::fs::rename(&object, &alias).unwrap();
            crate::os::unix::symlink(&alias, &object).unwrap();
            assert!(cache.read(&blobs, &reference).is_err());
            crate::os::fs::remove_file(&object).unwrap();
            assert!(cache.read(&blobs, &reference).is_err());
            crate::os::fs::rename(&alias, &object).unwrap();
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            // A changed protected field cannot borrow the prior digest's entry.
            for field in 0..5 {
                let mut changed = reference.clone();
                match field {
                    0 => changed.history[0] ^= 1,
                    1 => changed.execution[0] ^= 1,
                    2 => changed.length -= 1,
                    3 => changed.digest[0] ^= 1,
                    _ => {
                        changed.kind = if kind == Kind::FixedManifest {
                            Kind::AdmissionEvidence
                        } else {
                            Kind::FixedManifest
                        }
                    }
                }
                assert!(cache.read(&blobs, &changed).is_err());
                assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            }
            drop(blobs);
            let reopened = Blobs::open(&path, [1; 32], false).unwrap();
            let mut cold = ManifestFileCache::default();
            assert!(cold.entries.is_empty());
            assert_eq!(cold.read(&reopened, &reference).unwrap(), body);
            drop(reopened);
            crate::os::fs::remove_dir_all(path).unwrap();
        }
    }

    #[test]
    fn manifest_file_cache_bounds_eviction_and_nonpublic_kinds() {
        let (path, blobs) = setup("bounds");
        let mut cache = ManifestFileCache::default();
        let mut references = Vec::new();
        for (n, kind) in [
            (2, Kind::FixedManifest),
            (3, Kind::AdmissionEvidence),
            (4, Kind::AdmissionEvidence),
        ] {
            let body = vec![n; kind.limit() - HEADER];
            let (reference, _) = install(&blobs, n, kind, &body);
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            assert_eq!(
                cache.read(&blobs, &reference).unwrap(),
                blobs.read(&reference).unwrap()
            );
            assert!(cache.entries.len() <= ENTRIES);
            references.push(reference);
        }
        assert_eq!(cache.entries.len(), ENTRIES);
        assert!(cache
            .entries
            .iter()
            .all(|e| e.reference() != &references[0]));
        assert_eq!(
            cache
                .entries
                .iter()
                .map(|e| e.reference().length as usize)
                .sum::<usize>(),
            2 * Kind::AdmissionEvidence.limit()
        );
        assert_eq!(
            cache.read(&blobs, &references[0]).unwrap(),
            blobs.read(&references[0]).unwrap()
        );
        assert!(cache
            .entries
            .iter()
            .all(|e| e.reference() != &references[1]));
        let (private, _) = install(&blobs, 5, Kind::Request, &[8; 64]);
        assert!(cache.read(&blobs, &private).is_err());
        assert!(cache.entries.is_empty());
        assert_eq!(blobs.read(&private).unwrap(), vec![8; 64]);
        for length in [0, (Kind::FixedManifest.limit() + 1) as u32] {
            let mut invalid = references[0].clone();
            invalid.length = length;
            assert!(cache.read(&blobs, &invalid).is_err());
        }
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
    #[test]
    fn dependency_file_cache_rechecks_current_bytes_and_native_file_guards() {
        use crate::os::unix::PermissionsExt;
        let (label, kind) = ("dependencies", Kind::TallyDependencies);
        let (path, blobs) = setup(label);
        let body = vec![7; 128];
        let (reference, encoded) = install(&blobs, 2, kind, &body);
        let object = path
            .join("objects")
            .join(super::super::hex(&reference.digest));
        let mut cache = DependencyFileCache::default();
        assert_eq!(
            cache.read(&blobs, &reference).unwrap(),
            blobs.read(&reference).unwrap()
        );
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        assert_eq!(cache.0.entries.len(), 1);
        for position in [0, 5, 37, 69, 70, HEADER, encoded.len() - 1] {
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            let mut changed = encoded.clone();
            changed[position] ^= 1;
            let metadata = crate::os::fs::metadata(&object).unwrap();
            crate::os::fs::write(&object, changed).unwrap();
            // Same length and original timestamps must not hide changed bytes.
            crate::os::fs::File::options()
                .write(true)
                .open(&object)
                .unwrap()
                .set_times(
                    crate::os::fs::FileTimes::new()
                        .set_modified(metadata.modified().unwrap())
                        .set_accessed(metadata.accessed().unwrap()),
                )
                .unwrap();
            assert!(blobs.read(&reference).is_err());
            assert!(cache.read(&blobs, &reference).is_err());
            assert!(cache.0.entries.is_empty());
            crate::os::fs::write(&object, &encoded).unwrap();
        }
        for length in [encoded.len() - 1, encoded.len() + 1] {
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            let mut changed = encoded.clone();
            changed.resize(length, 0);
            crate::os::fs::write(&object, changed).unwrap();
            assert!(cache.read(&blobs, &reference).is_err());
            crate::os::fs::write(&object, &encoded).unwrap();
        }
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        assert!(cache
            .read(&Blobs::open(&path, [9; 32], false).unwrap(), &reference)
            .is_err());
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        crate::os::fs::set_permissions(&object, crate::os::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(cache.read(&blobs, &reference).is_err());
        crate::os::fs::set_permissions(&object, crate::os::fs::Permissions::from_mode(0o600))
            .unwrap();
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        let alias = path.join("alias");
        crate::os::fs::hard_link(&object, &alias).unwrap();
        assert!(cache.read(&blobs, &reference).is_err());
        crate::os::fs::remove_file(&alias).unwrap();
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        crate::os::fs::rename(&object, &alias).unwrap();
        crate::os::unix::symlink(&alias, &object).unwrap();
        assert!(cache.read(&blobs, &reference).is_err());
        crate::os::fs::remove_file(&object).unwrap();
        assert!(cache.read(&blobs, &reference).is_err());
        crate::os::fs::rename(&alias, &object).unwrap();
        assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        // A changed protected field cannot borrow the prior digest's entry.
        for field in 0..5 {
            let mut changed = reference.clone();
            match field {
                0 => changed.history[0] ^= 1,
                1 => changed.execution[0] ^= 1,
                2 => changed.length -= 1,
                3 => changed.digest[0] ^= 1,
                _ => {
                    changed.kind = if kind == Kind::FixedManifest {
                        Kind::AdmissionEvidence
                    } else {
                        Kind::FixedManifest
                    }
                }
            }
            assert!(cache.read(&blobs, &changed).is_err());
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
        }
        drop(blobs);
        let reopened = Blobs::open(&path, [1; 32], false).unwrap();
        let mut cold = DependencyFileCache::default();
        assert!(cold.0.entries.is_empty());
        assert_eq!(cold.read(&reopened, &reference).unwrap(), body);
        drop(reopened);
        crate::os::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn dependency_file_cache_bounds_eviction_and_other_kinds() {
        let (path, blobs) = setup("dependency-bounds");
        let mut cache = DependencyFileCache::default();
        let mut references = Vec::new();
        for (n, kind) in [
            (2, Kind::TallyDependencies),
            (3, Kind::TallyDependencies),
            (4, Kind::TallyDependencies),
        ] {
            let body = vec![n; kind.limit() - HEADER];
            let (reference, _) = install(&blobs, n, kind, &body);
            assert_eq!(cache.read(&blobs, &reference).unwrap(), body);
            assert_eq!(
                cache.read(&blobs, &reference).unwrap(),
                blobs.read(&reference).unwrap()
            );
            assert!(cache.0.entries.len() <= ENTRIES);
            references.push(reference);
        }
        assert_eq!(cache.0.entries.len(), ENTRIES);
        assert!(cache
            .0
            .entries
            .iter()
            .all(|e| e.reference() != &references[0]));
        assert_eq!(
            cache
                .0
                .entries
                .iter()
                .map(|e| e.reference().length as usize)
                .sum::<usize>(),
            2 * Kind::TallyDependencies.limit()
        );
        assert_eq!(
            cache.read(&blobs, &references[0]).unwrap(),
            blobs.read(&references[0]).unwrap()
        );
        assert!(cache
            .0
            .entries
            .iter()
            .all(|e| e.reference() != &references[1]));
        assert!(ManifestFileCache::default()
            .read(&blobs, &references[0])
            .is_err());
        let (other_public, _) = install(&blobs, 6, Kind::AdmissionEvidence, &[8; 64]);
        assert!(cache.read(&blobs, &other_public).is_err());
        assert!(cache.0.entries.is_empty());
        assert_eq!(
            cache.read(&blobs, &references[0]).unwrap(),
            blobs.read(&references[0]).unwrap()
        );
        let (private, _) = install(&blobs, 5, Kind::Request, &[8; 64]);
        assert!(cache.read(&blobs, &private).is_err());
        assert!(cache.0.entries.is_empty());
        assert_eq!(blobs.read(&private).unwrap(), vec![8; 64]);
        for length in [0, (Kind::TallyDependencies.limit() + 1) as u32] {
            let mut invalid = references[0].clone();
            invalid.length = length;
            assert!(cache.read(&blobs, &invalid).is_err());
        }
        drop(blobs);
        crate::os::fs::remove_dir_all(path).unwrap();
    }
}
