//! Test-only observation immediately before the actual backend invocation.
use crate::clock::Instant;
use std::cell::RefCell;
type Entry = (u8, [u8; 66]);
type Entries = Vec<Entry>;
#[derive(Clone, Debug)]
pub(crate) struct Timing {
    pub(crate) entry: Entry,
    pub(crate) micros: u128,
}
thread_local! { static TIMINGS: RefCell<Vec<Timing>> = const { RefCell::new(Vec::new()) }; }
thread_local! { static ENTRIES: RefCell<Option<Entries>> = const { RefCell::new(None) }; }
pub(crate) struct Capture(std::marker::PhantomData<std::rc::Rc<()>>);
impl Capture {
    pub(crate) fn start() -> Self {
        ENTRIES.with(|v| {
            assert!(v.borrow().is_none());
            *v.borrow_mut() = Some(vec![]);
        });
        TIMINGS.with(|v| v.borrow_mut().clear());
        Self(std::marker::PhantomData)
    }
    /// Successful backend signing plus its immediate partial verification only.
    /// Crash cuts, nonce derivation, storage and scheduling are outside this span.
    pub(crate) fn timings(&self) -> Vec<Timing> {
        TIMINGS.with(|v| v.borrow().clone())
    }
    pub(crate) fn entries(&self) -> Entries {
        ENTRIES.with(|v| v.borrow().as_ref().unwrap().clone())
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        ENTRIES.with(|v| *v.borrow_mut() = None);
        TIMINGS.with(|v| v.borrow_mut().clear());
    }
}
pub(super) fn record(seat: u8, nonce: [u8; 66]) {
    ENTRIES.with(|v| {
        if let Some(entries) = v.borrow_mut().as_mut() {
            entries.push((seat, nonce));
        }
    });
    // Child crash tests retain only public nonce fingerprints, never scalars.
    if let Some(path) = std::env::var_os("TALLY_PRIVATE_ENTRY_LOG") {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{}:{}", seat, crate::socket::event::lower_hex(&nonce)).unwrap();
        file.sync_all().unwrap();
    }
}

pub(super) fn started() -> Option<Instant> {
    ENTRIES.with(|v| v.borrow().is_some().then(Instant::now))
}
pub(super) fn verified(seat: u8, nonce: [u8; 66], started: Option<Instant>) {
    if let Some(started) = started {
        let micros = started.elapsed().as_micros();
        TIMINGS.with(|v| {
            v.borrow_mut().push(Timing {
                entry: (seat, nonce),
                micros,
            })
        });
    }
}
