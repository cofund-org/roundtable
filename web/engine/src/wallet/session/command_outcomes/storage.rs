//! Owned record consumers. Only this fresh reservation result can enter the
//! original command loop; existing rows always remain outcome lookups.
use super::*;
use command_store::jobs::Job;
use roundtable::elapsed::Deadline as NativeDeadline;
use roundtable::runtime::identity::command_record_digest;

pub(super) struct FreshReservation {
    recorded: RecordedCommand,
}
impl FreshReservation {
    pub(super) fn recorded(&self) -> RecordedCommand {
        self.recorded
    }
}
pub(super) enum Reservation {
    Fresh(FreshReservation),
    Existing(AppCommandOutcome),
}
pub(super) struct Snapshot {
    pub(super) saved: SavedCommand,
    pub(super) digest: [u8; 32],
}

pub(super) fn reserve_checked(
    session: &BrowserTableSession,
    token: &crate::wallet::network_runtime::ExecutionToken,
    until: NativeDeadline,
    recorded: RecordedCommand,
    saved: &SavedCommand,
    admission: impl FnOnce() -> Result<(), BrowserError> + Send + 'static,
) -> Result<Job<Reservation>, BrowserError> {
    let payload = Zeroizing::new(serde_json::to_vec(saved).map_err(core_error)?);
    Job::new(session, token, until, move |context| {
        let name = context.name(recorded.id())?;
        if let Some(bytes) = context.read(&name)? {
            let existing = decode_saved(&bytes, recorded.id())?;
            if existing.request != recorded.request {
                return Err(invalid(
                    "command identity was reused with different arguments",
                ));
            }
            return Ok(Reservation::Existing(existing.outcome));
        }
        admission()?;
        context.write(command_store::Change {
            name,
            expected: None,
            payload,
        })?;
        Ok(Reservation::Fresh(FreshReservation { recorded }))
    })
}
fn recovery_deadline() -> Result<NativeDeadline, BrowserError> {
    NativeDeadline::after(Duration::from_secs(10))
        .map_err(|_| invalid("command recovery deadline unavailable"))
}
pub(super) fn read(
    session: &BrowserTableSession,
    id: String,
) -> Result<Job<Option<Snapshot>>, BrowserError> {
    read_until(session, id, recovery_deadline()?)
}
pub(super) fn read_until(
    session: &BrowserTableSession,
    id: String,
    until: NativeDeadline,
) -> Result<Job<Option<Snapshot>>, BrowserError> {
    read_until_checked(session, id, until, || Ok(()))
}
pub(super) fn read_until_checked(
    session: &BrowserTableSession,
    id: String,
    until: NativeDeadline,
    admission: impl Fn() -> Result<(), BrowserError> + Send + 'static,
) -> Result<Job<Option<Snapshot>>, BrowserError> {
    valid_id(&id)?;
    // A bounded local recovery read remains available while foreground
    // execution is dormant. It never renews the original command's authority.
    Job::new(session, &session.wallet_open_owner, until, move |context| {
        admission()?;
        let name = context.name(&id)?;
        let result = context
            .read(&name)?
            .map(|bytes| {
                Ok(Snapshot {
                    saved: decode_saved(&bytes, &id)?,
                    digest: command_record_digest(&bytes),
                })
            })
            .transpose();
        // The check may carry the original query's slot. Keep it through read
        // completion, including when its caller drops the exported handle.
        drop(admission);
        result
    })
}

pub(super) fn update_until(
    session: &BrowserTableSession,
    id: String,
    expected: [u8; 32],
    saved: &SavedCommand,
    until: NativeDeadline,
    admission: impl Fn() -> Result<(), BrowserError> + Send + 'static,
) -> Result<Job<()>, BrowserError> {
    valid_id(&id)?;
    let payload = Zeroizing::new(serde_json::to_vec(saved).map_err(core_error)?);
    // Only secondary saved outcome/failure facts enter here. Private signatures
    // and reviews are already retained in their independent protocol stores.
    Job::new(session, &session.wallet_open_owner, until, move |context| {
        let name = context.name(&id)?;
        admission()?;
        let result = context.write(command_store::Change {
            name,
            expected: Some(expected),
            payload,
        });
        // Keep the original recovery source/slot through the actual write,
        // including when the exported caller abandons its in-flight query.
        drop(admission);
        result
    })
}
