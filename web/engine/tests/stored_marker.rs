/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
//! The browser marker's rules, over files kept in memory. The library itself is built only
//! for a browser, so the rules' file is taken in here by its path.
#[path = "../src/stored_marker.rs"]
#[allow(dead_code)]
mod stored_marker;

use bitcoin::hashes::{hmac, sha256, Hash as _, HashEngine as _};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use stored_marker::{Failed, Files, Refusal, Stored};

/// A folder in memory. Several markers can share one, as several page loads share a
/// browser's storage.
#[derive(Clone, Default)]
struct Folder {
    files: Rc<RefCell<BTreeMap<String, Vec<u8>>>>,
    /// The next number the "random source" gives: each root made is different.
    seed: Rc<Cell<u8>>,
    /// Faults to play: the next put fails, puts report success and store nothing, the lock is
    /// held elsewhere.
    put_fails: Rc<Cell<bool>>,
    put_lies: Rc<Cell<bool>>,
    lock_held: Rc<Cell<bool>>,
    locks: Rc<Cell<u32>>,
}

impl Files for Folder {
    fn read(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>, Failed> {
        assert!(self.locks.get() > 0, "read outside the lock");
        match self.files.borrow().get(name) {
            None => Ok(None),
            Some(bytes) if bytes.len() > limit => Err(Failed),
            Some(bytes) => Ok(Some(bytes.clone())),
        }
    }
    fn put(&self, name: &str, bytes: &[u8], only_new: bool) -> Result<bool, Failed> {
        assert!(self.locks.get() > 0, "written outside the lock");
        if self.put_fails.take() {
            return Err(Failed);
        }
        if only_new && self.files.borrow().contains_key(name) {
            return Ok(false);
        }
        if !self.put_lies.get() {
            self.files
                .borrow_mut()
                .insert(name.to_owned(), bytes.to_vec());
        }
        Ok(true)
    }
    fn remove(&self, name: &str) -> Result<(), Failed> {
        assert!(self.locks.get() > 0, "removed outside the lock");
        self.files.borrow_mut().remove(name);
        Ok(())
    }
    fn lock(&self) -> Result<u32, Failed> {
        if self.lock_held.get() || self.locks.get() > 0 {
            return Err(Failed);
        }
        self.locks.set(1);
        Ok(7)
    }
    fn unlock(&self, lock: u32) {
        assert_eq!(lock, 7);
        self.locks.set(0);
    }
    fn random(&self, bytes: &mut [u8; 32]) -> Result<(), Failed> {
        self.seed.set(self.seed.get() + 1);
        bytes.fill(self.seed.get());
        Ok(())
    }
}

const HISTORY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const OTHER_HISTORY: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const STREAM: &str = "0123456789abcdef0123456789abcdef";
const OTHER_STREAM: &str = "fedcba9876543210fedcba9876543210";
const MANIFEST: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const OTHER_MANIFEST: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn counter() -> String {
    format!("{HISTORY}-{STREAM}")
}

#[test]
fn a_marker_only_goes_up() {
    let marker = Stored::new(Folder::default());
    assert_eq!(marker.read(HISTORY, STREAM), Ok(None));
    assert_eq!(marker.advance(HISTORY, STREAM, 5), Ok("5".into()));
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(5)));
    // The same value again is the same marker; a lower one is refused and changes nothing.
    assert_eq!(marker.advance(HISTORY, STREAM, 5), Ok("5".into()));
    assert_eq!(marker.advance(HISTORY, STREAM, 4), Err(Refusal::Refused));
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(5)));
    assert_eq!(
        marker.advance(HISTORY, STREAM, u64::MAX),
        Ok(u64::MAX.to_string())
    );
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(u64::MAX)));
    // Each stream has its own.
    assert_eq!(marker.read(HISTORY, OTHER_STREAM), Ok(None));
    assert_eq!(marker.read(OTHER_HISTORY, STREAM), Ok(None));
}

#[test]
fn a_range_is_taken_only_from_where_the_marker_stands() {
    let marker = Stored::new(Folder::default());
    // Nothing stored: nothing to take from.
    assert_eq!(marker.consume(HISTORY, STREAM, 0, 8), Err(Refusal::Refused));
    marker.advance(HISTORY, STREAM, 8).unwrap();
    assert_eq!(marker.consume(HISTORY, STREAM, 8, 16), Ok("16".into()));
    // The same claim again starts from a place the marker has left.
    assert_eq!(
        marker.consume(HISTORY, STREAM, 8, 16),
        Err(Refusal::Refused)
    );
    // A claim must move the marker up.
    assert_eq!(
        marker.consume(HISTORY, STREAM, 16, 16),
        Err(Refusal::Refused)
    );
    assert_eq!(
        marker.consume(HISTORY, STREAM, 16, 3),
        Err(Refusal::Refused)
    );
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(16)));
}

#[test]
fn the_marker_outlives_the_page() {
    let folder = Folder::default();
    let first = Stored::new(folder.clone());
    first.advance(HISTORY, STREAM, 40).unwrap();
    first.bind_proposal(HISTORY, STREAM, MANIFEST).unwrap();
    let binding = first.installation_binding(HISTORY).unwrap();
    drop(first);
    // A page loaded again finds what the last one stored, and is the same installation.
    let second = Stored::new(folder);
    assert_eq!(second.read(HISTORY, STREAM), Ok(Some(40)));
    assert_eq!(second.advance(HISTORY, STREAM, 39), Err(Refusal::Refused));
    assert_eq!(second.consume(HISTORY, STREAM, 40, 41), Ok("41".into()));
    assert_eq!(
        second.bind_proposal(HISTORY, STREAM, OTHER_MANIFEST),
        Err(Refusal::Refused)
    );
    assert_eq!(second.installation_binding(HISTORY), Ok(binding));
}

#[test]
fn one_manifest_is_bound_to_a_stream_for_good() {
    let marker = Stored::new(Folder::default());
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, MANIFEST),
        Ok(MANIFEST.into())
    );
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, MANIFEST),
        Ok(MANIFEST.into())
    );
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, OTHER_MANIFEST),
        Err(Refusal::Refused)
    );
    // Another stream binds its own.
    assert_eq!(
        marker.bind_proposal(HISTORY, OTHER_STREAM, OTHER_MANIFEST),
        Ok(OTHER_MANIFEST.into())
    );
    // Removing the stream's counter does not free its binding.
    marker.advance(HISTORY, STREAM, 3).unwrap();
    assert_eq!(marker.remove(HISTORY, STREAM), Ok(STREAM.into()));
    assert_eq!(marker.read(HISTORY, STREAM), Ok(None));
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, OTHER_MANIFEST),
        Err(Refusal::Refused)
    );
    // Removing what is not there is not an error.
    assert_eq!(marker.remove(HISTORY, STREAM), Ok(STREAM.into()));
}

#[test]
fn what_is_not_a_manifest_is_not_bound() {
    let marker = Stored::new(Folder::default());
    let zeros = "0".repeat(64);
    let upper = MANIFEST.to_uppercase();
    for bad in [zeros.as_str(), upper.as_str(), &MANIFEST[..62], "", "zz"] {
        assert_eq!(
            marker.bind_proposal(HISTORY, STREAM, bad),
            Err(Refusal::Unavailable),
            "{bad}"
        );
    }
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, MANIFEST),
        Ok(MANIFEST.into())
    );
}

#[test]
fn only_a_history_and_a_stream_name_a_marker() {
    let folder = Folder::default();
    let marker = Stored::new(folder.clone());
    let upper = HISTORY.to_uppercase();
    for (history, stream) in [
        (&HISTORY[..63], STREAM),
        (upper.as_str(), STREAM),
        (HISTORY, &STREAM[..30]),
        (HISTORY, "../../../../roundtable/mutinynet"),
        ("", ""),
        (STREAM, HISTORY),
    ] {
        assert_eq!(marker.read(history, stream), Err(Refusal::Unavailable));
        assert_eq!(
            marker.advance(history, stream, 1),
            Err(Refusal::Unavailable)
        );
        assert_eq!(
            marker.consume(history, stream, 0, 1),
            Err(Refusal::Unavailable)
        );
        assert_eq!(marker.remove(history, stream), Err(Refusal::Unavailable));
        assert_eq!(
            marker.bind_proposal(history, stream, MANIFEST),
            Err(Refusal::Unavailable)
        );
    }
    assert_eq!(
        marker.installation_binding(&HISTORY[..62]),
        Err(Refusal::Unavailable)
    );
    assert!(
        folder.files.borrow().is_empty(),
        "a refused name wrote something"
    );
    // What a good name writes is one file, named by the two, in the folder itself.
    marker.advance(HISTORY, STREAM, 1).unwrap();
    assert_eq!(
        folder.files.borrow().keys().cloned().collect::<Vec<_>>(),
        vec![counter()]
    );
}

#[test]
fn a_browser_has_one_binding_for_a_history_and_keeps_it() {
    let folder = Folder::default();
    let marker = Stored::new(folder.clone());
    let binding = marker.installation_binding(HISTORY).unwrap();
    assert_eq!(marker.installation_binding(HISTORY), Ok(binding.clone()));
    assert_ne!(marker.installation_binding(OTHER_HISTORY).unwrap(), binding);
    // The contract's digest: keyed by the root this folder holds, over the tag and the history.
    let root = folder
        .files
        .borrow()
        .get(".nonce-host-binding-key")
        .cloned()
        .unwrap();
    assert_eq!(root.len(), 32);
    let mut engine = hmac::HmacEngine::<sha256::Hash>::new(&root);
    engine.input(b"Roundtable/NonceHostBinding/v1");
    let history: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&HISTORY[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    engine.input(&history);
    let expected: String = hmac::Hmac::from_engine(engine)
        .to_byte_array()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(binding, expected);
    // Another browser makes another root, and is another installation.
    let elsewhere = Stored::new(Folder {
        seed: Rc::new(Cell::new(100)),
        ..Folder::default()
    });
    assert_ne!(elsewhere.installation_binding(HISTORY).unwrap(), binding);
}

#[test]
fn what_the_folder_holds_that_is_no_marker_is_not_read_as_one() {
    let folder = Folder::default();
    let marker = Stored::new(folder.clone());
    for bad in [
        &b""[..],
        b"12a",
        b"-1",
        b"+1",
        b" 7",
        b"18446744073709551616",
        b"123456789012345678901",
    ] {
        folder.files.borrow_mut().insert(counter(), bad.to_vec());
        assert_eq!(
            marker.read(HISTORY, STREAM),
            Err(Refusal::Unavailable),
            "{bad:?}"
        );
        assert_eq!(
            marker.advance(HISTORY, STREAM, 9),
            Err(Refusal::Unavailable),
            "{bad:?}"
        );
        assert_eq!(
            marker.consume(HISTORY, STREAM, 1, 9),
            Err(Refusal::Unavailable),
            "{bad:?}"
        );
        assert_eq!(
            folder.files.borrow().get(&counter()).unwrap(),
            bad,
            "a bad file was written over"
        );
    }
    let proposal = format!("{}.proposal", counter());
    for bad in [
        &b"short"[..],
        "0".repeat(64).as_bytes(),
        MANIFEST.to_uppercase().as_bytes(),
        &[b'a'; 65],
    ] {
        folder
            .files
            .borrow_mut()
            .insert(proposal.clone(), bad.to_vec());
        assert_eq!(
            marker.bind_proposal(HISTORY, STREAM, MANIFEST),
            Err(Refusal::Unavailable),
            "{bad:?}"
        );
    }
    for bad in [&[0u8; 32][..], &[1u8; 31], &[1u8; 33]] {
        folder
            .files
            .borrow_mut()
            .insert(".nonce-host-binding-key".into(), bad.to_vec());
        assert_eq!(
            marker.installation_binding(HISTORY),
            Err(Refusal::Unavailable),
            "{bad:?}"
        );
        assert_eq!(
            folder
                .files
                .borrow()
                .get(".nonce-host-binding-key")
                .unwrap(),
            bad,
            "a bad root was replaced"
        );
    }
}

#[test]
fn a_write_counts_only_when_the_store_holds_it() {
    let folder = Folder::default();
    let marker = Stored::new(folder.clone());
    // A write that fails is no answer, and leaves what was there.
    folder.put_fails.set(true);
    assert_eq!(
        marker.advance(HISTORY, STREAM, 3),
        Err(Refusal::Unavailable)
    );
    assert_eq!(marker.read(HISTORY, STREAM), Ok(None));
    marker.advance(HISTORY, STREAM, 3).unwrap();
    folder.put_fails.set(true);
    assert_eq!(
        marker.consume(HISTORY, STREAM, 3, 4),
        Err(Refusal::Unavailable)
    );
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(3)));
    // A store that says yes and keeps nothing: the receipt names what it holds, not what was
    // asked for, so the engine sees the write did not happen.
    folder.put_lies.set(true);
    assert_eq!(marker.advance(HISTORY, STREAM, 9), Ok("3".into()));
    assert_eq!(marker.consume(HISTORY, STREAM, 3, 9), Ok("3".into()));
    assert_eq!(
        marker.advance(HISTORY, OTHER_STREAM, 9),
        Err(Refusal::Unavailable)
    );
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, MANIFEST),
        Err(Refusal::Unavailable)
    );
    assert_eq!(
        marker.installation_binding(HISTORY),
        Err(Refusal::Unavailable)
    );
}

#[test]
fn a_folder_held_elsewhere_gives_no_answer() {
    let folder = Folder::default();
    let marker = Stored::new(folder.clone());
    marker.advance(HISTORY, STREAM, 3).unwrap();
    folder.lock_held.set(true);
    assert_eq!(marker.read(HISTORY, STREAM), Err(Refusal::Unavailable));
    assert_eq!(
        marker.advance(HISTORY, STREAM, 4),
        Err(Refusal::Unavailable)
    );
    assert_eq!(
        marker.consume(HISTORY, STREAM, 3, 4),
        Err(Refusal::Unavailable)
    );
    assert_eq!(marker.remove(HISTORY, STREAM), Err(Refusal::Unavailable));
    assert_eq!(
        marker.bind_proposal(HISTORY, STREAM, MANIFEST),
        Err(Refusal::Unavailable)
    );
    assert_eq!(
        marker.installation_binding(HISTORY),
        Err(Refusal::Unavailable)
    );
    folder.lock_held.set(false);
    // Nothing moved meanwhile, and every call gave the lock back.
    assert_eq!(marker.read(HISTORY, STREAM), Ok(Some(3)));
    assert_eq!(folder.locks.get(), 0);
}
