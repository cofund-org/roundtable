//! Host-marker/journal ordering for unordered fixed-window nonce claims.
//!
//! These operations do not approve a payment or derive a signing nonce. The
//! proposer-fixed executor must first verify the complete immutable signing
//! plan, and must check its exact claims again before saving/releasing results.
use super::nonce_marker::{MarkerError, MarkerKey, NonceMarker};
use crate::motion::nonce_window::{self, Descriptor, Id, Scope, WindowId};
#[cfg(test)]
use crate::store::nonce_windows::Retirement;
use crate::store::nonce_windows::{Claim, Record, Window};
use crate::store::orderings::{Ledger, LedgerError};

/// Distinct from every valid 32-entry consumed mask, and representable by all
/// existing host implementations (the old counter already reached this value).
use roundtable_core::runtime::nonce_allocation as allocation;

pub(crate) use evidence::Burn;
use roundtable_core::runtime::nonce_claim as claiming;
use roundtable_core::runtime::nonce_evidence as evidence;
use roundtable_core::runtime::nonce_retirement as retirement;
const RETIRED: u64 = retirement::RETIRED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Error {
    Invalid,
    WrongScope,
    Unknown,
    Retired,
    Used,
    Capacity,
    AllocationState,
    RetirementState,
    EvidenceState,
    ClaimState,
    ClaimClosed,
    Marker(MarkerError),
    Store(LedgerError),
}
impl From<LedgerError> for Error {
    fn from(e: LedgerError) -> Self {
        Self::Store(e)
    }
}
impl From<MarkerError> for Error {
    fn from(e: MarkerError) -> Self {
        Self::Marker(e)
    }
}

#[cfg(test)]
fn allocation_key(ledger: &Ledger) -> MarkerKey {
    allocation::allocation_key(ledger.history_identity())
}
fn window_key(ledger: &Ledger, id: WindowId) -> MarkerKey {
    allocation::window_key(ledger.history_identity(), id)
}

impl From<allocation::Error> for Error {
    fn from(error: allocation::Error) -> Self {
        match error {
            allocation::Error::Invalid => Self::Invalid,
            allocation::Error::Capacity => Self::Capacity,
            allocation::Error::WrongScope => Self::WrongScope,
            allocation::Error::State | allocation::Error::Reply => Self::AllocationState,
        }
    }
}
/// One native host operation. The staged adapter intercepts Append and sends
/// it to its already reserved journal lane. Legacy callers drain the same rules.
pub(crate) fn allocation_effect(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    action: &allocation::Action,
) -> Result<allocation::Value, Error> {
    use allocation::{Action, Value};
    let value = match action {
        Action::Installation(history) => {
            let binding = marker.installation_binding(*history)?;
            if binding == [0; 32] {
                return Err(Error::Marker(MarkerError::Unavailable));
            }
            Value::Binding(binding)
        }
        Action::ReadAllocation(key) | Action::ReadWindow(key) => Value::Counter(marker.read(*key)?),
        Action::InitializeAllocation(key) | Action::InitializeWindow(key) => {
            marker.advance(*key, 0)?;
            Value::Done
        }
        Action::Consume {
            key,
            previous,
            next,
        } => {
            marker.consume(*key, *previous, *next)?;
            Value::Done
        }
        Action::Preflight(record) => {
            ledger.preflight_nonce_window(record)?;
            Value::Done
        }
        Action::Append(record) => {
            allocation_before_append(record);
            ledger.nonce_window_record(record.clone())?;
            Value::Done
        }
    };
    allocation_completed(action);
    Ok(value)
}
pub(crate) fn allocation_before_append(record: &Record) {
    #[cfg(any(test, feature = "test-support"))]
    if matches!(record, Record::AllocationInitialized) {
        crate::table::cut::Cut::FixedWindowCounterCreated.reached();
    }
    let _ = record;
}
pub(crate) fn allocation_completed(action: &allocation::Action) {
    #[cfg(any(test, feature = "test-support"))]
    match action {
        allocation::Action::Consume { .. } => {
            crate::table::cut::Cut::FixedWindowGenerationSpent.reached()
        }
        allocation::Action::Append(Record::Opened(_)) => {
            crate::table::cut::Cut::FixedWindowOpenedRecorded.reached()
        }
        allocation::Action::InitializeWindow(_) => {
            crate::table::cut::Cut::FixedWindowOpened.reached()
        }
        _ => {}
    }
    let _ = action;
}

fn installation(ledger: &Ledger, marker: &dyn NonceMarker) -> Result<Id, Error> {
    let history = ledger.history_identity();
    let binding = marker.installation_binding(history)?;
    if binding == [0; 32] {
        return Err(Error::Marker(MarkerError::Unavailable));
    }
    Ok(nonce_window::installation(history, binding))
}

/// Cold recovery may report an absent local authorization only with an intact
/// installation. A marker ahead of its journal can represent interrupted or
/// rolled-back private work. Inspection must never reconcile or consume it.
pub(crate) fn history_matches_marker(
    ledger: &Ledger,
    marker: &dyn NonceMarker,
) -> Result<bool, Error> {
    let index = ledger.nonce_windows()?;
    let installation = installation(ledger, marker)?;
    if index.host_installation != Some(installation)
        || index.windows.is_empty()
        || marker.read(allocation::allocation_key(ledger.history_identity()))?
            != Some(index.last_generation)
    {
        return Ok(false);
    }
    for (id, window) in &index.windows {
        if window.retired.is_none()
            && (window.descriptor.installation != installation
                || marker.read(window_key(ledger, *id))? != Some(u64::from(window.used())))
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Read-only delivery gate. An offer is only a hint to its proposer, but an
/// already retired/fully used local window should not be advertised as supply.
pub(crate) fn advertisable(
    ledger: &Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
) -> Result<bool, Error> {
    Ok(available_mask(ledger, marker, id)? != 0)
}

pub(crate) fn available_mask(
    ledger: &Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
) -> Result<u32, Error> {
    let index = ledger.nonce_windows()?;
    let Some(window) = index.windows.get(&id) else {
        return Ok(0);
    };
    if window.retired.is_some() || window.descriptor.installation != installation(ledger, marker)? {
        return Ok(0);
    }
    let Some(value) = marker.read(window_key(ledger, id))? else {
        return Ok(0);
    };
    if value > u64::from(window.descriptor.full_mask())
        || value as u32 & window.used() != window.used()
    {
        return Ok(0);
    }
    Ok(window.descriptor.full_mask() & !(value as u32))
}

/// Reserve a never-repeated generation before opening a window. Random salt
/// remains required, but repeated randomness cannot recreate a retired window.
/// No marker is reconstructed from SQL, journal state, or missing relay history.
pub(crate) fn open(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    scope: Scope,
    salt: Id,
    count: u8,
) -> Result<Descriptor, Error> {
    let mut job = allocation::Allocation::new(
        ledger.history_identity(),
        &ledger.nonce_windows()?,
        scope,
        salt,
        count,
    )?;
    loop {
        let request = job.request()?;
        let value = allocation_effect(ledger, marker, request.action())?;
        if let Some(descriptor) = job.apply(request.complete(value))? {
            return Ok(descriptor);
        }
    }
}

/// Reconcile bit *inclusion*, never numeric magnitude. Unknown consumed bits
/// become unavailable without acquiring any claim or resumption authority.
pub(crate) fn reconcile(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
) -> Result<Window, Error> {
    reconcile_inner(ledger, marker, id, expected, None)
}

pub(crate) fn reconcile_in_act(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    act: Id,
) -> Result<Window, Error> {
    reconcile_inner(ledger, marker, id, expected, Some(act))
}

fn reconcile_inner(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    act: Option<Id>,
) -> Result<Window, Error> {
    let job = evidence::Evidence::reconcile(ledger.history_identity(), id, expected.clone(), act)?;
    match drain_evidence(ledger, Some(marker), job)? {
        evidence::Outcome::Window(window) => Ok(*window),
        _ => Err(Error::EvidenceState),
    }
}

impl From<evidence::Error> for Error {
    fn from(error: evidence::Error) -> Self {
        match error {
            evidence::Error::Invalid => Self::Invalid,
            evidence::Error::WrongScope => Self::WrongScope,
            evidence::Error::Unknown => Self::Unknown,
            evidence::Error::Retired => Self::Retired,
            evidence::Error::Marker(error) => Self::Marker(error),
            evidence::Error::State | evidence::Error::Reply => Self::EvidenceState,
        }
    }
}
/// Marker errors remain typed values so admitted negative journal duties run.
/// Storage errors abort; staged callers intercept Append for exact receipts.
pub(crate) fn evidence_effect(
    ledger: &mut Ledger,
    marker: Option<&dyn NonceMarker>,
    action: &evidence::Action,
) -> Result<evidence::Value, Error> {
    use evidence::{Action, Value};
    let marker = marker.ok_or(MarkerError::Unavailable);
    Ok(match action {
        Action::ReadWindow(id) => Value::Window(ledger.nonce_windows()?.windows.get(id).cloned()),
        Action::Installation(history) => {
            Value::Binding(marker.and_then(|m| m.installation_binding(*history)))
        }
        Action::ReadMarker(key) => Value::Counter(marker.and_then(|m| m.read(*key))),
        Action::Park(key) => Value::Marker(marker.and_then(|m| m.advance(*key, RETIRED))),
        Action::Consume {
            key,
            previous,
            next,
        } => Value::Marker(marker.and_then(|m| m.consume(*key, *previous, *next))),
        Action::Preflight(w) => {
            preflight(ledger, w.act, &w.record)?;
            Value::Done
        }
        Action::Append(w) => {
            write(ledger, w.act, w.record.clone())?;
            Value::Done
        }
    })
}
fn drain_evidence(
    ledger: &mut Ledger,
    marker: Option<&dyn NonceMarker>,
    mut job: evidence::Evidence,
) -> Result<evidence::Outcome, Error> {
    loop {
        let request = job.request()?;
        let value = evidence_effect(ledger, marker, request.action())?;
        if let Some(outcome) = job.apply(request.complete(value))? {
            return Ok(outcome);
        }
    }
}

/// This seat's own verified approval, read back from the relays, used these
/// positions for the context (`owner`, `transcript`). Mark them used in the
/// marker and the journal, with no claim receipt and no signing authority, so
/// no later context can claim them after a rollback lost the local record. It
/// needs no consent: the evidence is this seat's own signature. A different
/// local claim on any of the bits fences the window.
///
/// A host that can't answer never blocks this. The journal mark still bars
/// this copy, and if the host really lacks the bits, the next reconciliation
/// finds it behind the journal and retires the window.
#[cfg(test)]
pub(crate) fn burn(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    mask: u32,
    owner: Id,
    transcript: Id,
) -> Result<Burn, Error> {
    burn_optional(ledger, Some(marker), id, expected, mask, owner, transcript)
}

/// Absence of the host marker cannot erase independently authenticated use.
/// This produces only negative evidence; it never grants signing authority.
pub(crate) fn burn_optional(
    ledger: &mut Ledger,
    marker: Option<&dyn NonceMarker>,
    id: WindowId,
    expected: &Scope,
    mask: u32,
    owner: Id,
    transcript: Id,
) -> Result<Burn, Error> {
    let job = evidence::Evidence::burn(
        ledger.history_identity(),
        id,
        expected.clone(),
        mask,
        owner,
        transcript,
    )?;
    match drain_evidence(ledger, marker, job)? {
        evidence::Outcome::Burn(outcome) => Ok(outcome),
        _ => Err(Error::EvidenceState),
    }
}

#[cfg(test)]
pub(crate) fn claim(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    claim: Claim,
) -> Result<(), Error> {
    claim_inner(ledger, marker, id, expected, claim, None)
}

pub(crate) fn claim_in_act(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    claim: Claim,
    act: Id,
) -> Result<(), Error> {
    claim_inner(ledger, marker, id, expected, claim, Some(act))
}

fn claim_inner(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    claim: Claim,
    act: Option<Id>,
) -> Result<(), Error> {
    let mut job =
        claiming::Claim::new(ledger.history_identity(), id, expected.clone(), claim, act)?;
    loop {
        let request = job.request()?;
        let value = claim_effect(ledger, marker, request.action())?;
        if job.apply(request.complete(value))? {
            return Ok(());
        }
    }
}
impl From<claiming::Error> for Error {
    fn from(error: claiming::Error) -> Self {
        match error {
            claiming::Error::Window(error) => error.into(),
            claiming::Error::Used => Self::Used,
            claiming::Error::Closed => Self::ClaimClosed,
            claiming::Error::State | claiming::Error::Reply => Self::ClaimState,
        }
    }
}
pub(crate) fn claim_effect(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    action: &evidence::Action,
) -> Result<evidence::Value, Error> {
    let value = evidence_effect(ledger, Some(marker), action)?;
    claim_completed(action, &value);
    Ok(value)
}
pub(crate) fn claim_completed(action: &evidence::Action, value: &evidence::Value) {
    #[cfg(any(test, feature = "test-support"))]
    match (action, value) {
        (evidence::Action::Consume { .. }, evidence::Value::Marker(Ok(()))) => {
            crate::table::cut::Cut::FixedAfterHostClaim.reached()
        }
        (
            evidence::Action::Append(evidence::Write {
                record: Record::Claimed { .. },
                ..
            }),
            evidence::Value::Done,
        ) => crate::table::cut::Cut::FixedAfterNonceClaim.reached(),
        _ => {}
    }
    let _ = (action, value);
}

#[cfg(test)]
pub(crate) fn can_resume(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    claim: Claim,
) -> Result<bool, Error> {
    Ok(reconcile(ledger, marker, id, expected)?.claimed_by(claim))
}

pub(crate) fn can_resume_in_act(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
    claim: Claim,
    act: Id,
) -> Result<bool, Error> {
    Ok(reconcile_inner(ledger, marker, id, expected, Some(act))?.claimed_by(claim))
}

fn preflight(ledger: &Ledger, act: Option<Id>, record: &Record) -> Result<(), Error> {
    match act {
        Some(act) => ledger.preflight_fixed_nonce(act, record)?,
        None => ledger.preflight_nonce_window(record)?,
    }
    Ok(())
}
fn write(ledger: &mut Ledger, act: Option<Id>, record: Record) -> Result<(), Error> {
    match act {
        Some(act) => ledger.fixed_nonce_record(act, record)?,
        None => ledger.nonce_window_record(record)?,
    }
    Ok(())
}

/// Retire before cleanup. A copied old journal sees a terminal or absent marker
/// and cannot resume. Allocation generations prevent a new window reusing its
/// identity even after both its retired journal entry and marker are removed.
pub(crate) fn retire(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    id: WindowId,
    expected: &Scope,
) -> Result<(), Error> {
    if ledger.tally_allocation_needed(id)? {
        return Err(Error::Used);
    }
    let index = ledger.nonce_windows()?;
    let window = index.windows.get(&id).ok_or(Error::Unknown)?;
    let mut job = retirement::Retirement::remove(ledger.history_identity(), window, expected)?;
    loop {
        let request = job.request()?;
        let value = retirement_effect(ledger, marker, request.action())?;
        if job.apply(request.complete(value))? {
            return Ok(());
        }
    }
}

impl From<retirement::Error> for Error {
    fn from(error: retirement::Error) -> Self {
        match error {
            retirement::Error::Invalid => Self::Invalid,
            retirement::Error::WrongScope => Self::WrongScope,
            retirement::Error::State | retirement::Error::Reply => Self::RetirementState,
        }
    }
}
/// One host operation. Tally intercepts appends for its retained journal lane;
/// the compatibility path drains exactly this same shared retirement ordering.
pub(crate) fn retirement_effect(
    ledger: &mut Ledger,
    marker: &dyn NonceMarker,
    action: &retirement::Action,
) -> Result<retirement::Value, Error> {
    use retirement::{Action, Value};
    let value = match action {
        Action::Installation(history) => {
            let binding = marker.installation_binding(*history)?;
            if binding == [0; 32] {
                return Err(Error::Marker(MarkerError::Unavailable));
            }
            Value::Binding(binding)
        }
        Action::Read(key) => Value::Counter(marker.read(*key)?),
        Action::Park(key) => {
            marker.advance(*key, RETIRED)?;
            Value::Done
        }
        Action::Remove(key) => {
            marker.remove(*key)?;
            Value::Done
        }
        Action::Preflight(record) => {
            ledger.preflight_nonce_window(record)?;
            Value::Done
        }
        Action::Append(record) => {
            retirement_before_append(record);
            ledger.nonce_window_record(record.clone())?;
            Value::Done
        }
    };
    retirement_completed(action);
    Ok(value)
}
pub(crate) fn retirement_before_append(record: &Record) {
    #[cfg(any(test, feature = "test-support"))]
    if matches!(record, Record::Retired { .. }) {
        crate::table::cut::Cut::FixedWindowRetireMarked.reached();
    }
    let _ = record;
}
pub(crate) fn retirement_completed(action: &retirement::Action) {
    #[cfg(any(test, feature = "test-support"))]
    match action {
        retirement::Action::Append(Record::Retired { .. }) => {
            crate::table::cut::Cut::FixedWindowRetiredRecorded.reached()
        }
        retirement::Action::Remove(_) => crate::table::cut::Cut::FixedWindowMarkerRemoved.reached(),
        retirement::Action::Append(Record::Cleaned { .. }) => {
            crate::table::cut::Cut::FixedWindowCleaned.reached()
        }
        _ => {}
    }
    let _ = action;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{member::OsEntropy, nonce_marker::MemoryMarker, seams::StoreLayout};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn layout(name: &str) -> StoreLayout {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mdk-fixed-window-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        StoreLayout::beside(&root, "member")
    }
    fn fixture(name: &str) -> (StoreLayout, Ledger, MemoryMarker, Descriptor) {
        let layout = layout(name);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let source = nonce_window::fixture();
        let d = open(
            &mut ledger,
            &marker,
            source.scope,
            source.salt,
            source.count,
        )
        .unwrap();
        (layout, ledger, marker, d)
    }
    fn receipt(mask: u32) -> Claim {
        Claim {
            mask,
            owner: [6; 32],
            transcript: [7; 32],
        }
    }
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).unwrap();
            }
        }
    }
    fn cloned_layout(source: &StoreLayout, name: &str) -> StoreLayout {
        let target = layout(name);
        copy(
            source.database.parent().unwrap(),
            target.database.parent().unwrap(),
        );
        target
    }

    #[test]
    fn reverse_order_claims_resume_exactly_after_reopen_and_checkpoint() {
        let (l, mut ledger, marker, d) = fixture("reverse");
        for mask in [1 << 31, 0b11, 1 << 8] {
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(mask)).unwrap();
        }
        let before = ledger.nonce_windows().unwrap();
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        assert_eq!(before, ledger.nonce_windows().unwrap());
        for mask in [1 << 31, 0b11, 1 << 8] {
            assert!(can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(mask)).unwrap());
        }
        assert!(!can_resume(
            &mut ledger,
            &marker,
            d.id(),
            &d.scope,
            Claim {
                transcript: [8; 32],
                ..receipt(3)
            }
        )
        .unwrap());
        assert!(!can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap());
    }

    #[test]
    fn ambiguous_marker_write_never_becomes_a_claim_receipt() {
        let (_, mut ledger, marker, d) = fixture("uncertain");
        marker.fail_after_next_consume();
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(5)),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert!(ledger.nonce_windows().unwrap().windows[&d.id()]
            .claims
            .is_empty());
        assert!(!can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(5)).unwrap());
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Used)
        );
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(2)).unwrap();
        assert_eq!(marker.get(window_key(&ledger, d.id())), Some(7));
    }

    #[test]
    fn marker_ahead_after_crash_burns_only_unreceipted_entries() {
        let (l, ledger, marker, d) = fixture("crash-gap");
        marker
            .consume(window_key(&ledger, d.id()), 0, 1 << 9)
            .unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        assert!(!can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 9)).unwrap());
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap();
        assert!(can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap());
    }

    #[test]
    fn a_larger_number_that_lost_a_bit_retires_the_window() {
        let (_, mut ledger, marker, d) = fixture("lost-bits");
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(3)).unwrap();
        marker.set(window_key(&ledger, d.id()), Some(4));
        assert_eq!(
            can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(3)),
            Err(Error::Retired)
        );
        assert_eq!(
            ledger.nonce_windows().unwrap().windows[&d.id()].retired,
            Some(Retirement::MarkerBehind)
        );
    }

    #[test]
    fn missing_unavailable_and_wrong_scope_never_authorize_or_reset() {
        let (_, mut ledger, marker, d) = fixture("gates");
        let before = ledger.nonce_windows().unwrap();
        let mut other = d.scope.clone();
        other.configuration[0] ^= 1;
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &other, receipt(1)),
            Err(Error::WrongScope)
        );
        assert_eq!(before, ledger.nonce_windows().unwrap());
        marker.set_unavailable(true);
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert_eq!(before, ledger.nonce_windows().unwrap());
        marker.set_unavailable(false);
        marker.set(window_key(&ledger, d.id()), None);
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Retired)
        );
        assert_eq!(marker.get(window_key(&ledger, d.id())), None);
    }

    #[test]
    fn retired_marker_cleanup_cannot_recreate_a_window_even_with_repeated_salt() {
        let (_, mut ledger, marker, d) = fixture("retire");
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap();
        retire(&mut ledger, &marker, d.id(), &d.scope).unwrap();
        assert_eq!(marker.get(window_key(&ledger, d.id())), None);
        let next = open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count).unwrap();
        assert_ne!(next.id(), d.id());
        assert_eq!(next.generation, d.generation + 1);
        assert_eq!(
            can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Unknown)
        );
    }

    #[test]
    fn failed_host_cleanup_stays_owed_until_a_successful_retry() {
        struct RefusesCleanup<'a>(&'a MemoryMarker);
        impl NonceMarker for RefusesCleanup<'_> {
            fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
                self.0.bind_proposal(key, manifest)
            }
            fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
                self.0.installation_binding(history)
            }
            fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
                self.0.read(key)
            }
            fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
                self.0.advance(key, value)
            }
            fn consume(
                &self,
                key: MarkerKey,
                expected: u64,
                value: u64,
            ) -> Result<(), MarkerError> {
                self.0.consume(key, expected, value)
            }
            fn remove(&self, _: MarkerKey) -> Result<(), MarkerError> {
                Err(MarkerError::Unavailable)
            }
        }
        let (layout, mut ledger, marker, d) = fixture("cleanup-fails");
        assert_eq!(
            retire(&mut ledger, &RefusesCleanup(&marker), d.id(), &d.scope),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert_eq!(
            ledger.nonce_windows().unwrap().windows[&d.id()].retired,
            Some(Retirement::Local)
        );
        assert_eq!(marker.get(window_key(&ledger, d.id())), Some(RETIRED));
        ledger.checkpoint_journal_for_test().unwrap();
        drop(ledger);
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        assert_eq!(
            ledger.nonce_windows().unwrap().windows[&d.id()].retired,
            Some(Retirement::Local)
        );
        retire(&mut ledger, &marker, d.id(), &d.scope).unwrap();
        assert!(!ledger
            .nonce_windows()
            .unwrap()
            .windows
            .contains_key(&d.id()));
        assert_eq!(marker.get(window_key(&ledger, d.id())), None);
        assert_eq!(
            ledger.nonce_windows().unwrap().last_generation,
            d.generation
        );
    }

    #[test]
    fn older_folder_uses_the_host_generation_and_cannot_reuse_consumed_entries() {
        let (l, ledger, marker, d) = fixture("rollback");
        drop(ledger);
        let backup = cloned_layout(&l, "rollback-copy");
        let mut live = Ledger::open(&l, &mut OsEntropy).unwrap();
        claim(&mut live, &marker, d.id(), &d.scope, receipt(1)).unwrap();
        let second = open(&mut live, &marker, d.scope.clone(), d.salt, d.count).unwrap();
        let mut restored = Ledger::open(&backup, &mut OsEntropy).unwrap();
        assert_eq!(
            claim(&mut restored, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Used)
        );
        let third = open(&mut restored, &marker, d.scope.clone(), d.salt, d.count).unwrap();
        assert_eq!(third.generation, second.generation + 1);
        assert_ne!(third.id(), second.id());
        claim(&mut restored, &marker, d.id(), &d.scope, receipt(2)).unwrap();
        assert!(can_resume(&mut live, &marker, d.id(), &d.scope, receipt(1)).unwrap());
    }

    #[test]
    fn missing_allocation_marker_is_never_recreated_from_the_journal() {
        let (_, mut ledger, marker, d) = fixture("allocation-missing");
        marker.set(allocation_key(&ledger), None);
        assert_eq!(
            open(&mut ledger, &marker, d.scope, d.salt, d.count),
            Err(Error::AllocationState)
        );
        assert_eq!(marker.get(allocation_key(&ledger)), None);
    }

    #[test]
    fn an_uncertain_allocation_skips_its_generation_without_publishing_a_window() {
        let (_, mut ledger, marker, d) = fixture("allocation-uncertain");
        let before = ledger.nonce_windows().unwrap();
        marker.fail_after_next_consume();
        assert_eq!(
            open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert_eq!(before, ledger.nonce_windows().unwrap());
        let next = open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count).unwrap();
        assert_eq!(next.generation, d.generation + 2);
        assert_ne!(next.id(), d.id());
    }

    #[test]
    fn a_folder_from_before_allocator_creation_does_not_reset_its_surviving_marker() {
        let l = layout("pre-init");
        let ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        drop(ledger);
        let copy = cloned_layout(&l, "pre-init-copy");
        let marker = MemoryMarker::default();
        let mut live = Ledger::open(&l, &mut OsEntropy).unwrap();
        let source = nonce_window::fixture();
        let first = open(
            &mut live,
            &marker,
            source.scope.clone(),
            source.salt,
            source.count,
        )
        .unwrap();
        let mut restored = Ledger::open(&copy, &mut OsEntropy).unwrap();
        let next = open(
            &mut restored,
            &marker,
            source.scope,
            source.salt,
            source.count,
        )
        .unwrap();
        assert_eq!(next.generation, first.generation + 1);
        assert_ne!(next.id(), first.id());
    }

    #[test]
    fn a_pre_allocator_copy_on_another_host_cannot_repeat_a_consumed_window() {
        let live_layout = layout("pre-init-other-host");
        let ledger = Ledger::open(&live_layout, &mut OsEntropy).unwrap();
        drop(ledger);
        let old_folder = cloned_layout(&live_layout, "pre-init-other-host-copy");
        let mut live = Ledger::open(&live_layout, &mut OsEntropy).unwrap();
        let original_host = MemoryMarker::default();
        let source = nonce_window::fixture();
        let first = open(
            &mut live,
            &original_host,
            source.scope.clone(),
            source.salt,
            source.count,
        )
        .unwrap();
        claim(
            &mut live,
            &original_host,
            first.id(),
            &first.scope,
            receipt(1),
        )
        .unwrap();
        let mut restored = Ledger::open(&old_folder, &mut OsEntropy).unwrap();
        let other_host = MemoryMarker::default();
        // The copy predates the initialization record, and this host has no
        // marker from the original. Repeated opening entropy must not recover
        // the same descriptor: nonce derivation is bound to these exact bytes.
        match open(
            &mut restored,
            &other_host,
            source.scope,
            source.salt,
            source.count,
        ) {
            Err(_) => {}
            Ok(next) => assert_ne!(
                next, first,
                "the old nonce identity must not be recreated on a different host"
            ),
        }
    }

    #[test]
    fn copied_numeric_markers_do_not_make_a_window_belong_to_another_host() {
        let (_, mut ledger, original, d) = fixture("binding-copy");
        let other = MemoryMarker::default();
        for key in original.keys() {
            other.set(key, original.get(key));
        }
        let before = ledger.nonce_windows().unwrap();
        assert!(!advertisable(&ledger, &other, d.id()).unwrap());
        assert_eq!(
            claim(&mut ledger, &other, d.id(), &d.scope, receipt(1)),
            Err(Error::WrongScope)
        );
        assert_eq!(
            retire(&mut ledger, &other, d.id(), &d.scope),
            Err(Error::WrongScope)
        );
        assert_eq!(ledger.nonce_windows().unwrap(), before);
        assert_eq!(other.get(window_key(&ledger, d.id())), Some(0));
        claim(&mut ledger, &original, d.id(), &d.scope, receipt(1)).unwrap();
    }

    #[test]
    fn unavailable_host_binding_cannot_initialize_allocation() {
        let l = layout("binding-unavailable");
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let d = nonce_window::fixture();
        let before = ledger.nonce_windows().unwrap();
        marker.set_unavailable(true);
        assert_eq!(
            open(&mut ledger, &marker, d.scope.clone(), d.salt, d.count),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert_eq!(ledger.nonce_windows().unwrap(), before);
        assert!(marker.keys().is_empty());
        marker.set_unavailable(false);
        open(&mut ledger, &marker, d.scope, d.salt, d.count).unwrap();
    }

    #[test]
    fn two_copied_histories_cannot_both_receive_the_same_claim() {
        use std::sync::{Arc, Barrier};
        struct RacingMarker {
            inner: Arc<MemoryMarker>,
            ready: Arc<Barrier>,
            key: MarkerKey,
        }
        impl NonceMarker for RacingMarker {
            fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
                self.inner.bind_proposal(key, manifest)
            }
            fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
                self.inner.installation_binding(history)
            }
            fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
                let value = self.inner.read(key)?;
                if key == self.key {
                    self.ready.wait();
                }
                Ok(value)
            }
            fn consume(
                &self,
                key: MarkerKey,
                expected: u64,
                value: u64,
            ) -> Result<(), MarkerError> {
                self.inner.consume(key, expected, value)
            }
            fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
                self.inner.advance(key, value)
            }
            fn remove(&self, key: MarkerKey) -> Result<(), MarkerError> {
                self.inner.remove(key)
            }
        }
        let (l, ledger, marker, d) = fixture("race");
        let key = window_key(&ledger, d.id());
        drop(ledger);
        let copy = cloned_layout(&l, "race-copy");
        let marker = Arc::new(marker);
        let ready = Arc::new(Barrier::new(2));
        let threads = [l, copy]
            .into_iter()
            .enumerate()
            .map(|(i, layout)| {
                let marker = RacingMarker {
                    inner: marker.clone(),
                    ready: ready.clone(),
                    key,
                };
                let d = d.clone();
                std::thread::spawn(move || {
                    let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
                    let result = claim(
                        &mut ledger,
                        &marker,
                        d.id(),
                        &d.scope,
                        Claim {
                            transcript: [i as u8 + 10; 32],
                            ..receipt(3)
                        },
                    );
                    (
                        result,
                        ledger.nonce_windows().unwrap().windows[&d.id()]
                            .claims
                            .len(),
                    )
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|(r, _)| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|(r, _)| *r == Err(Error::Marker(MarkerError::Refused)))
                .count(),
            1
        );
        assert_eq!(
            results.iter().map(|(_, receipts)| receipts).sum::<usize>(),
            1
        );
        assert_eq!(marker.get(key), Some(3));
    }

    #[test]
    fn both_schemes_use_the_same_claim_process_and_cannot_share_a_scope() {
        let (_, mut ledger, marker, frost) = fixture("both-schemes");
        let mut scope = frost.scope.clone();
        scope.scheme = nonce_window::Scheme::Musig2;
        let musig = open(&mut ledger, &marker, scope, frost.salt, 32).unwrap();
        assert_ne!(musig.id(), frost.id());
        for d in [&frost, &musig] {
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 31)).unwrap();
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap();
            assert!(can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 31)).unwrap());
        }
        assert_eq!(
            can_resume(&mut ledger, &marker, frost.id(), &musig.scope, receipt(1)),
            Err(Error::WrongScope)
        );
    }

    #[test]
    fn a_real_file_marker_persists_the_unordered_claims() {
        let l = layout("file-host");
        let marker_path: PathBuf = l.database.parent().unwrap().join("host-markers");
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        let marker = super::super::nonce_marker::TestFileMarker::new(marker_path.clone());
        let source = nonce_window::fixture();
        let d = open(
            &mut ledger,
            &marker,
            source.scope,
            source.salt,
            source.count,
        )
        .unwrap();
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 31)).unwrap();
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap();
        drop(ledger);
        drop(marker);
        let marker = super::super::nonce_marker::TestFileMarker::new(marker_path);
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        assert!(can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 31)).unwrap());
        assert!(can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap());
    }

    #[test]
    fn offer_delivery_checks_the_host_without_mutating_or_retiring_on_unavailability() {
        let l = layout("offer-delivery");
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        let marker = MemoryMarker::default();
        let source = nonce_window::fixture();
        let d = open(
            &mut ledger,
            &marker,
            source.scope,
            source.salt,
            source.count,
        )
        .unwrap();
        let before = ledger.nonce_windows().unwrap();
        assert!(advertisable(&ledger, &marker, d.id()).unwrap());
        marker.set_unavailable(true);
        assert_eq!(
            advertisable(&ledger, &marker, d.id()),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        marker.set_unavailable(false);
        marker.set(window_key(&ledger, d.id()), Some(u64::from(d.full_mask())));
        assert!(!advertisable(&ledger, &marker, d.id()).unwrap());
        assert_eq!(ledger.nonce_windows().unwrap(), before);
    }

    /// The parked value a local retirement leaves on the host (1 << 32)
    /// means the window is finished. A claim retires the window locally,
    /// writes no claim receipt and leaves the host value alone. Later
    /// reconcile and resume calls are refused.
    #[test]
    fn a_parked_retired_marker_retires_the_window_without_a_claim() {
        let (_, mut ledger, marker, d) = fixture("parked-retired");
        let key = window_key(&ledger, d.id());
        marker.set(key, Some(RETIRED));
        assert_eq!(
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Retired)
        );
        let windows = ledger.nonce_windows().unwrap();
        assert_eq!(windows.windows[&d.id()].retired, Some(Retirement::Local));
        assert!(
            windows.windows[&d.id()].claims.is_empty(),
            "no claim receipt is written"
        );
        assert_eq!(
            marker.get(key),
            Some(RETIRED),
            "the host value is left as it was"
        );
        assert_eq!(
            reconcile(&mut ledger, &marker, d.id(), &d.scope),
            Err(Error::Retired)
        );
        assert_eq!(
            can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(1)),
            Err(Error::Retired)
        );
    }

    /// A host value with a bit outside the window's entries cannot record
    /// this window's use. Reconcile, claim and resume each retire such a
    /// window as invalid and write no claim receipt. This covers a small
    /// window with one bit too many and full windows with values past
    /// 32 bits other than the parked one.
    #[test]
    fn marker_values_outside_the_window_retire_it_as_invalid() {
        let (_, mut ledger, marker, full) = fixture("invalid-marker");
        let small = open(&mut ledger, &marker, full.scope.clone(), full.salt, 4).unwrap();
        assert_eq!(small.full_mask(), 0b1111);
        let third = open(&mut ledger, &marker, full.scope.clone(), full.salt, 32).unwrap();
        for (d, value) in [(&small, 0b1_0000), (&full, RETIRED + 1), (&third, u64::MAX)] {
            marker.set(window_key(&ledger, d.id()), Some(value));
        }
        assert_eq!(
            reconcile(&mut ledger, &marker, small.id(), &small.scope),
            Err(Error::Retired)
        );
        assert_eq!(
            claim(&mut ledger, &marker, full.id(), &full.scope, receipt(1)),
            Err(Error::Retired)
        );
        assert_eq!(
            can_resume(&mut ledger, &marker, third.id(), &third.scope, receipt(1)),
            Err(Error::Retired)
        );
        let windows = ledger.nonce_windows().unwrap();
        for d in [&small, &full, &third] {
            assert_eq!(
                windows.windows[&d.id()].retired,
                Some(Retirement::MarkerInvalid)
            );
            assert!(
                windows.windows[&d.id()].claims.is_empty(),
                "no claim receipt is written"
            );
        }
    }

    /// A fresh store and host-marker folder for one process-death case. The
    /// marker lives beside the wallet folder, never inside it.
    #[cfg(any(test, feature = "test-support"))]
    fn crash_home(name: &str) -> (PathBuf, StoreLayout) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mdk-window-crash-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(root.join("wallet")).unwrap();
        let layout = StoreLayout::beside(&root.join("wallet"), "member");
        (root, layout)
    }

    /// Run `window_crash_child` for `step` ("open" or "retire") and require
    /// that it died at `cut` (SIGABRT from Cut::reached, cut.rs:393).
    #[cfg(any(test, feature = "test-support"))]
    fn window_step_dies(root: &Path, step: &str, cut: crate::table::cut::Cut) {
        use std::os::unix::process::ExitStatusExt;
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "table::nonce_windows::tests::window_crash_child",
                "--nocapture",
            ])
            .env("MDK_WINDOW_CRASH_HOME", root)
            .env("MDK_WINDOW_CRASH_STEP", step)
            .env("MDK_WINDOW_CRASH_CUT", cut.name())
            .output()
            .unwrap();
        assert_eq!(
            output.status.signal(),
            Some(6),
            "{}: the child did not die at its cut: {}",
            cut.name(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Child half of the window tests: open or retire one window over the
    /// parent's store and host folder, with one cut armed. Does nothing
    /// unless the parent named a store.
    #[cfg(any(test, feature = "test-support"))]
    #[test]
    fn window_crash_child() {
        let Ok(home) = std::env::var("MDK_WINDOW_CRASH_HOME") else {
            return;
        };
        let root = Path::new(&home);
        let layout = StoreLayout::beside(&root.join("wallet"), "member");
        let marker = super::super::nonce_marker::TestFileMarker::new(root.join("host"));
        let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
        let source = nonce_window::fixture();
        std::env::set_var(
            crate::table::cut::Cut::VARIABLE,
            std::env::var("MDK_WINDOW_CRASH_CUT").unwrap(),
        );
        if std::env::var("MDK_WINDOW_CRASH_STEP").unwrap() == "open" {
            let _ = open(
                &mut ledger,
                &marker,
                source.scope,
                source.salt,
                source.count,
            );
        } else {
            let id = *ledger
                .nonce_windows()
                .unwrap()
                .windows
                .keys()
                .next()
                .unwrap();
            let _ = retire(&mut ledger, &marker, id, &source.scope);
        }
        panic!("the requested window cut was not reached");
    }

    /// A process that dies anywhere inside opening a window never makes an
    /// entry usable twice. The host generation never goes back, a spent
    /// generation is skipped, a window saved without its host mask is retired
    /// and never reset, earlier receipts are untouched, and the next open gets
    /// a new generation and identity. Dying between the first journal record
    /// and the host counter leaves opening refused: the storage contract
    /// accepts that cost rather than rebuilding a missing counter.
    #[cfg(any(test, feature = "test-support"))]
    #[test]
    fn window_open_process_death_never_reuses_a_generation_or_an_entry() {
        use crate::table::cut::Cut;
        use crate::table::nonce_marker::TestFileMarker;
        for (cut, first) in [
            (Cut::FixedWindowCounterCreated, true),
            (Cut::FixedWindowGenerationSpent, true),
            (Cut::FixedWindowGenerationSpent, false),
            (Cut::FixedWindowOpenedRecorded, false),
            (Cut::FixedWindowOpened, false),
        ] {
            let label = format!("{} (first window: {first})", cut.name());
            let (root, layout) = crash_home("open");
            let marker = TestFileMarker::new(root.join("host"));
            let source = nonce_window::fixture();
            let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            // Unless this is the store's first window, an earlier window holds
            // one receipt that must survive untouched.
            let earlier = (!first).then(|| {
                let d = open(
                    &mut ledger,
                    &marker,
                    source.scope.clone(),
                    source.salt,
                    source.count,
                )
                .unwrap();
                claim(&mut ledger, &marker, d.id(), &d.scope, receipt(0b101)).unwrap();
                d
            });
            let before = ledger.nonce_windows().unwrap();
            let peak_before = marker.read(allocation_key(&ledger)).unwrap();
            let earlier_mask = earlier
                .as_ref()
                .map(|d| marker.read(window_key(&ledger, d.id())).unwrap());
            drop(ledger);

            window_step_dies(&root, "open", cut);

            let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            let after = ledger.nonce_windows().unwrap();
            let peak = marker.read(allocation_key(&ledger)).unwrap();
            assert!(
                after.last_generation >= before.last_generation,
                "{label}: the journal generation went back"
            );
            if let (Some(old), Some(new)) = (peak_before, peak) {
                assert!(new >= old, "{label}: the host generation went back");
            }
            if let (Some(d), Some(mask)) = (&earlier, earlier_mask) {
                assert_eq!(
                    after.windows[&d.id()].claims,
                    before.windows[&d.id()].claims,
                    "{label}: an earlier receipt changed"
                );
                assert_eq!(
                    marker.read(window_key(&ledger, d.id())).unwrap(),
                    mask,
                    "{label}: an earlier host mask changed"
                );
                assert!(
                    can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(0b101)).unwrap(),
                    "{label}: an earlier receipt stopped resuming"
                );
                assert!(
                    !can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(0b1)).unwrap(),
                    "{label}: part of a receipt resumed"
                );
            }
            let crashed = after
                .windows
                .values()
                .find(|w| earlier.as_ref().is_none_or(|d| w.descriptor.id() != d.id()))
                .cloned();
            match cut {
                Cut::FixedWindowCounterCreated => {
                    // The host counter is created before the journal records
                    // that allocation began, so a death between the two leaves
                    // an unjournaled counter at zero, which the next open
                    // adopts. A journaled start whose counter is missing can
                    // then only mean the counter was lost, which stays refused
                    // (storage contract, "Failure boundaries").
                    assert!(
                        !after.allocation_initialized,
                        "{label}: allocation was journaled before its host counter existed"
                    );
                    assert_eq!(
                        peak,
                        Some(0),
                        "{label}: the host counter was not created first"
                    );
                    assert!(crashed.is_none(), "{label}: a window was opened");
                }
                Cut::FixedWindowGenerationSpent => {
                    assert!(
                        crashed.is_none(),
                        "{label}: the spent generation opened a window"
                    );
                    assert_eq!(
                        peak,
                        Some(after.last_generation + 1),
                        "{label}: the host did not spend exactly one generation"
                    );
                }
                Cut::FixedWindowOpenedRecorded => {
                    let w = crashed.expect("the opened record is durable");
                    let id = w.descriptor.id();
                    assert_eq!(
                        marker.read(window_key(&ledger, id)).unwrap(),
                        None,
                        "{label}"
                    );
                    assert!(
                        !advertisable(&ledger, &marker, id).unwrap(),
                        "{label}: a window without its host mask is offered"
                    );
                    assert_eq!(
                        claim(&mut ledger, &marker, id, &w.descriptor.scope, receipt(1)),
                        Err(Error::Retired),
                        "{label}: a window without its host mask was used"
                    );
                    assert_eq!(
                        ledger.nonce_windows().unwrap().windows[&id].retired,
                        Some(Retirement::MarkerMissing),
                        "{label}"
                    );
                    assert_eq!(
                        marker.read(window_key(&ledger, id)).unwrap(),
                        None,
                        "{label}: retiring recreated the host mask"
                    );
                }
                Cut::FixedWindowOpened => {
                    let w = crashed.expect("the opened window is durable");
                    let id = w.descriptor.id();
                    assert_eq!(
                        marker.read(window_key(&ledger, id)).unwrap(),
                        Some(0),
                        "{label}"
                    );
                    assert!(advertisable(&ledger, &marker, id).unwrap(), "{label}");
                    claim(&mut ledger, &marker, id, &w.descriptor.scope, receipt(1)).unwrap();
                    assert!(
                        can_resume(&mut ledger, &marker, id, &w.descriptor.scope, receipt(1))
                            .unwrap()
                    );
                    assert_eq!(
                        claim(
                            &mut ledger,
                            &marker,
                            id,
                            &w.descriptor.scope,
                            Claim {
                                transcript: [9; 32],
                                ..receipt(1)
                            }
                        ),
                        Err(Error::Used),
                        "{label}: one entry was claimed twice"
                    );
                }
                _ => unreachable!(),
            }
            // The next open converges on a new generation and identity.
            let seen = ledger
                .nonce_windows()
                .unwrap()
                .windows
                .values()
                .map(|w| (w.descriptor.generation, w.descriptor.id()))
                .collect::<Vec<_>>();
            let spent = marker.read(allocation_key(&ledger)).unwrap().unwrap();
            let next = open(
                &mut ledger,
                &marker,
                source.scope.clone(),
                source.salt,
                source.count,
            )
            .unwrap_or_else(|e| panic!("{label}: the next open failed: {e:?}"));
            assert!(
                next.generation > spent,
                "{label}: a spent generation was reused"
            );
            assert!(
                seen.iter()
                    .all(|(g, id)| *g < next.generation && *id != next.id()),
                "{label}: a window identity came back"
            );
            assert_eq!(
                marker.read(allocation_key(&ledger)).unwrap(),
                Some(next.generation),
                "{label}: host and journal disagree on the newest generation"
            );
            claim(
                &mut ledger,
                &marker,
                next.id(),
                &next.scope,
                receipt(1 << 31),
            )
            .unwrap();
            // A checkpoint and a reopen keep exactly this state.
            let settled = ledger.nonce_windows().unwrap();
            ledger.checkpoint_journal_for_test().unwrap();
            drop(ledger);
            let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            assert_eq!(
                ledger.nonce_windows().unwrap(),
                settled,
                "{label}: a checkpoint changed windows"
            );
        }
    }

    /// A process that dies anywhere inside retiring a window leaves it
    /// retired for good. While the journal lists it, its host mask never drops
    /// below its claims; it is never offered, claimed or resumed again; and
    /// retiring again finishes the cleanup without lowering the generation
    /// floor, so the next window gets a new identity.
    #[cfg(any(test, feature = "test-support"))]
    #[test]
    fn window_retire_process_death_keeps_the_window_retired() {
        use crate::table::cut::Cut;
        use crate::table::nonce_marker::TestFileMarker;
        for cut in [
            Cut::FixedWindowRetireMarked,
            Cut::FixedWindowRetiredRecorded,
            Cut::FixedWindowMarkerRemoved,
            Cut::FixedWindowCleaned,
        ] {
            let label = cut.name();
            let (root, layout) = crash_home("retire");
            let marker = TestFileMarker::new(root.join("host"));
            let source = nonce_window::fixture();
            let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            let d = open(
                &mut ledger,
                &marker,
                source.scope.clone(),
                source.salt,
                source.count,
            )
            .unwrap();
            claim(&mut ledger, &marker, d.id(), &d.scope, receipt(0b11)).unwrap();
            let before = ledger.nonce_windows().unwrap();
            let key = window_key(&ledger, d.id());
            drop(ledger);

            window_step_dies(&root, "retire", cut);

            let mut ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            let host = marker.read(key).unwrap();
            match ledger.nonce_windows().unwrap().windows.get(&d.id()) {
                Some(w) => {
                    assert_eq!(
                        w.claims,
                        before.windows[&d.id()].claims,
                        "{label}: a receipt changed"
                    );
                    match host {
                        Some(value) => assert!(
                            value >= RETIRED || value as u32 & w.used() == w.used(),
                            "{label}: the host mask lost a claimed entry"
                        ),
                        None => assert!(
                            w.retired.is_some(),
                            "{label}: the host mask went before the journal retired the window"
                        ),
                    }
                }
                None => assert_eq!(
                    host, None,
                    "{label}: the journal forgot a window the host still holds"
                ),
            }
            assert!(
                !advertisable(&ledger, &marker, d.id()).unwrap(),
                "{label}: a retiring window is offered"
            );
            let refused = claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1 << 9));
            assert!(
                matches!(refused, Err(Error::Retired | Error::Unknown)),
                "{label}: a retiring window took a claim: {refused:?}"
            );
            assert!(
                !matches!(
                    can_resume(&mut ledger, &marker, d.id(), &d.scope, receipt(0b11)),
                    Ok(true)
                ),
                "{label}: a retiring window resumed a receipt"
            );
            if let Some(w) = ledger.nonce_windows().unwrap().windows.get(&d.id()) {
                assert!(
                    w.retired.is_some(),
                    "{label}: the window came back from retirement"
                );
            }
            // The next retire finishes the cleanup.
            match retire(&mut ledger, &marker, d.id(), &d.scope) {
                Ok(()) | Err(Error::Unknown) => {}
                other => panic!("{label}: retiring again failed: {other:?}"),
            }
            let settled = ledger.nonce_windows().unwrap();
            assert!(
                !settled.windows.contains_key(&d.id()),
                "{label}: the window was not cleaned"
            );
            assert_eq!(
                marker.read(key).unwrap(),
                None,
                "{label}: the host mask was left behind"
            );
            assert_eq!(
                settled.last_generation, d.generation,
                "{label}: cleanup lowered the generation floor"
            );
            let next = open(
                &mut ledger,
                &marker,
                source.scope.clone(),
                source.salt,
                source.count,
            )
            .unwrap();
            assert!(
                next.generation > d.generation && next.id() != d.id(),
                "{label}: the retired identity came back"
            );
            let settled = ledger.nonce_windows().unwrap();
            ledger.checkpoint_journal_for_test().unwrap();
            drop(ledger);
            let ledger = Ledger::open(&layout, &mut OsEntropy).unwrap();
            assert_eq!(
                ledger.nonce_windows().unwrap(),
                settled,
                "{label}: a checkpoint changed windows"
            );
        }
    }

    /// Delegates everything but removal, which fails, so a test can see what
    /// retirement left on the host before cleanup.
    struct KeepsMarkers<'a>(&'a MemoryMarker);
    impl NonceMarker for KeepsMarkers<'_> {
        fn bind_proposal(&self, key: MarkerKey, manifest: [u8; 32]) -> Result<(), MarkerError> {
            self.0.bind_proposal(key, manifest)
        }
        fn installation_binding(&self, history: [u8; 32]) -> Result<[u8; 32], MarkerError> {
            self.0.installation_binding(history)
        }
        fn read(&self, key: MarkerKey) -> Result<Option<u64>, MarkerError> {
            self.0.read(key)
        }
        fn advance(&self, key: MarkerKey, value: u64) -> Result<(), MarkerError> {
            self.0.advance(key, value)
        }
        fn consume(&self, key: MarkerKey, expected: u64, value: u64) -> Result<(), MarkerError> {
            self.0.consume(key, expected, value)
        }
        fn remove(&self, _: MarkerKey) -> Result<(), MarkerError> {
            Err(MarkerError::Unavailable)
        }
    }

    #[test]
    fn a_marker_that_lost_a_bit_is_parked_for_every_other_copy() {
        let (l, ledger, marker, d) = fixture("behind-parks");
        drop(ledger);
        let older = cloned_layout(&l, "behind-parks-older");
        let mut ledger = Ledger::open(&l, &mut OsEntropy).unwrap();
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(0b10)).unwrap();
        // The host loses the claimed bit, as a faulty backend can.
        let key = window_key(&ledger, d.id());
        marker.set(key, Some(0));
        assert_eq!(
            reconcile(&mut ledger, &marker, d.id(), &d.scope),
            Err(Error::Retired)
        );
        assert_eq!(
            marker.get(key),
            Some(RETIRED),
            "detection fences the host at once"
        );
        // An older copy that never saw bit 1 can no longer take it.
        let mut older = Ledger::open(&older, &mut OsEntropy).unwrap();
        assert_eq!(
            claim(
                &mut older,
                &marker,
                d.id(),
                &d.scope,
                Claim {
                    transcript: [8; 32],
                    ..receipt(0b10)
                }
            ),
            Err(Error::Retired)
        );
    }

    #[test]
    fn cleanup_parks_a_window_the_journal_already_retired() {
        let (_, mut ledger, marker, d) = fixture("retired-parks");
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(1)).unwrap();
        let key = window_key(&ledger, d.id());
        // Recovery retires in the journal alone, leaving the host value live.
        ledger
            .nonce_window_record(Record::Retired {
                window: d.id(),
                reason: Retirement::Local,
            })
            .unwrap();
        assert_eq!(marker.get(key), Some(1));
        assert_eq!(
            retire(&mut ledger, &KeepsMarkers(&marker), d.id(), &d.scope),
            Err(Error::Marker(MarkerError::Unavailable))
        );
        assert_eq!(
            marker.get(key),
            Some(RETIRED),
            "cleanup parks before it removes"
        );
        retire(&mut ledger, &marker, d.id(), &d.scope).unwrap();
        assert_eq!(marker.get(key), None);
    }

    #[test]
    fn own_public_evidence_fences_positions_a_whole_rollback_forgot() {
        let (l, ledger, marker, d) = fixture("burn-rollback");
        drop(ledger);
        let snapshot = cloned_layout(&l, "burn-rollback-snapshot");
        let mut live = Ledger::open(&l, &mut OsEntropy).unwrap();
        claim(&mut live, &marker, d.id(), &d.scope, receipt(0b10)).unwrap();
        let key = window_key(&live, d.id());
        drop(live);
        // A whole-host rollback brings back both the folder and the marker.
        marker.set(key, Some(0));
        let mut restored = Ledger::open(&snapshot, &mut OsEntropy).unwrap();
        // The seat's own approval for [6; 32] / [7; 32] comes back from a relay.
        assert_eq!(
            burn(
                &mut restored,
                &marker,
                d.id(),
                &d.scope,
                0b10,
                [6; 32],
                [7; 32]
            ),
            Ok(Burn::Burned)
        );
        assert_eq!(marker.get(key), Some(0b10));
        assert_eq!(
            restored.nonce_windows().unwrap().windows[&d.id()].skipped,
            0b10
        );
        // A second context now finds the position used.
        assert_eq!(
            claim(
                &mut restored,
                &marker,
                d.id(),
                &d.scope,
                Claim {
                    owner: [8; 32],
                    transcript: [9; 32],
                    mask: 0b10
                }
            ),
            Err(Error::Used)
        );
        // Seeing the same evidence again changes nothing.
        assert_eq!(
            burn(
                &mut restored,
                &marker,
                d.id(),
                &d.scope,
                0b10,
                [6; 32],
                [7; 32]
            ),
            Ok(Burn::Nothing)
        );
        assert_eq!(marker.get(key), Some(0b10));
    }

    // Research boundary: the supported marker contract excludes coherent
    // rollback with the journal. Tally needs independent evidence here.
    #[test]
    fn coherent_restore_has_no_local_signal_when_both_use_records_disappear() {
        let (l, ledger, marker, d) = fixture("coherent-history-loss");
        drop(ledger);
        let snapshot = cloned_layout(&l, "coherent-history-loss-copy");
        let mut first = Ledger::open(&l, &mut OsEntropy).unwrap();
        let key = window_key(&first, d.id());
        claim(&mut first, &marker, d.id(), &d.scope, receipt(0b10)).unwrap();
        assert_eq!(marker.get(key), Some(0b10));
        drop(first); // Predecessor ends before its successor starts.

        marker.set(key, Some(0)); // Simulated coherent host rollback.
        let mut successor = Ledger::open(&snapshot, &mut OsEntropy).unwrap();
        let observed = reconcile(&mut successor, &marker, d.id(), &d.scope).unwrap();
        assert_eq!(observed.used(), 0);
        assert!(observed.retired.is_none());
        assert_eq!(
            claim(
                &mut successor,
                &marker,
                d.id(),
                &d.scope,
                Claim {
                    owner: [8; 32],
                    transcript: [9; 32],
                    mask: 0b10,
                }
            ),
            Ok(())
        );
        // Reservation only, not a second signature or key-recovery attack.
        // The separate height model exercises the proposed Tally audit.
    }

    #[test]
    fn coherent_restore_can_also_erase_a_nonce_retirement_decision() {
        let (l, ledger, marker, d) = fixture("coherent-retirement-loss");
        drop(ledger);
        let snapshot = cloned_layout(&l, "coherent-retirement-loss-copy");
        let mut first = Ledger::open(&l, &mut OsEntropy).unwrap();
        let key = window_key(&first, d.id());
        retire(&mut first, &marker, d.id(), &d.scope).unwrap();
        assert!(!advertisable(&first, &marker, d.id()).unwrap());
        drop(first);

        marker.set(key, Some(0));
        let mut successor = Ledger::open(&snapshot, &mut OsEntropy).unwrap();
        assert!(advertisable(&successor, &marker, d.id()).unwrap());
        assert_eq!(
            claim(&mut successor, &marker, d.id(), &d.scope, receipt(1)),
            Ok(())
        );
        // A persisted retirement bit is not an independent rollback anchor.
    }

    #[test]
    fn own_public_evidence_after_a_folder_rollback_skips_the_bits_the_host_kept() {
        let (l, ledger, marker, d) = fixture("burn-folder");
        drop(ledger);
        let snapshot = cloned_layout(&l, "burn-folder-snapshot");
        let mut live = Ledger::open(&l, &mut OsEntropy).unwrap();
        claim(&mut live, &marker, d.id(), &d.scope, receipt(0b100)).unwrap();
        drop(live);
        // Only the folder went back; the host kept bit 2.
        let mut restored = Ledger::open(&snapshot, &mut OsEntropy).unwrap();
        assert_eq!(
            burn(
                &mut restored,
                &marker,
                d.id(),
                &d.scope,
                0b100,
                [6; 32],
                [7; 32]
            ),
            Ok(Burn::Burned)
        );
        assert_eq!(marker.get(window_key(&restored, d.id())), Some(0b100));
        assert_eq!(
            restored.nonce_windows().unwrap().windows[&d.id()].used(),
            0b100
        );
    }

    #[test]
    fn own_public_evidence_for_the_same_context_is_a_no_op() {
        let (_, mut ledger, marker, d) = fixture("burn-same");
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(0b1)).unwrap();
        let before = ledger.nonce_windows().unwrap();
        assert_eq!(
            burn(
                &mut ledger,
                &marker,
                d.id(),
                &d.scope,
                0b1,
                [6; 32],
                [7; 32]
            ),
            Ok(Burn::Nothing)
        );
        assert_eq!(ledger.nonce_windows().unwrap(), before);
        assert_eq!(marker.get(window_key(&ledger, d.id())), Some(1));
    }

    #[test]
    fn own_public_evidence_for_another_context_fences_the_window() {
        let (_, mut ledger, marker, d) = fixture("burn-conflict");
        claim(&mut ledger, &marker, d.id(), &d.scope, receipt(0b11)).unwrap();
        // This seat's own public approval used bit 1 for a different context:
        // one nonce has now been used twice.
        assert_eq!(
            burn(
                &mut ledger,
                &marker,
                d.id(),
                &d.scope,
                0b10,
                [6; 32],
                [9; 32]
            ),
            Ok(Burn::Conflict)
        );
        assert_eq!(
            ledger.nonce_windows().unwrap().windows[&d.id()].retired,
            Some(Retirement::Local)
        );
        assert_eq!(marker.get(window_key(&ledger, d.id())), Some(RETIRED));
        assert_eq!(
            claim(
                &mut ledger,
                &marker,
                d.id(),
                &d.scope,
                Claim {
                    transcript: [5; 32],
                    ..receipt(0b100)
                }
            ),
            Err(Error::Retired)
        );
    }

    #[test]
    fn own_public_evidence_ignores_windows_this_history_never_held() {
        let (_, mut ledger, marker, d) = fixture("burn-unknown");
        let mut other = d.clone();
        other.salt[0] ^= 1;
        let before = ledger.nonce_windows().unwrap();
        assert_eq!(
            burn(
                &mut ledger,
                &marker,
                other.id(),
                &other.scope,
                0b1,
                [6; 32],
                [7; 32]
            ),
            Ok(Burn::Nothing)
        );
        assert_eq!(ledger.nonce_windows().unwrap(), before);
    }
}
