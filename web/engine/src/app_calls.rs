//! The engine's requests for the Kotlin host running in this same worker.
//!
//! The host sends a request in the application envelope's JSON
//! (`crate::wallet::app_worker`); the engine starts its own job for it,
//! and the host polls for the reply. Each call here is direct and blocking, as
//! the host's calls are on Android and the desktop, and takes the host's step
//! (`browser_host::tick`) afterwards.
//!
//! What the envelope cannot carry crosses beside it. Sessions and live reviews
//! stay in this worker, and the host holds them as numbers. Custody and files
//! are host handles (`crate::wallet::host_handles`): the host deposits the
//! bytes and passes the handle wherever the native apps pass a file descriptor.
//! A refusal's detail is read beside its fault reply.
//!
//! The developer log is the engine's own object too, held here as a number.
//! Its reads are requests like any other; a page's frames and an export's
//! files come beside the reply.
use crate::wallet::app_worker::{self, AppJob, Finished, Given};
use crate::wallet::{
    host_handles, BrowserTableDeveloperLog, BrowserTableInvitationDecisions,
    BrowserTableInvitationReview, BrowserTableReview, BrowserTableSession,
};
use crate::{now, text, tick};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::Arc;
use wasm_bindgen::prelude::*;

struct Job {
    /// The binding's job; none for a read answered at once.
    job: Option<AppJob>,
    /// The reply, once finished and until the host takes it.
    reply: Option<Vec<u8>>,
    /// What the finished job produced beside its reply, until the host takes it.
    beside: Option<Finished>,
}

thread_local! {
    static NEXT: RefCell<u32> = const { RefCell::new(1) };
    static JOBS: RefCell<BTreeMap<u32, Job>> = const { RefCell::new(BTreeMap::new()) };
    static SESSIONS: RefCell<BTreeMap<u32, Arc<BrowserTableSession>>> = const { RefCell::new(BTreeMap::new()) };
    static REVIEWS: RefCell<BTreeMap<u32, Arc<BrowserTableReview>>> = const { RefCell::new(BTreeMap::new()) };
    static INVITATIONS: RefCell<BTreeMap<u32, Arc<BrowserTableInvitationReview>>> = const { RefCell::new(BTreeMap::new()) };
    static DECISIONS: RefCell<BTreeMap<u32, Arc<BrowserTableInvitationDecisions>>> = const { RefCell::new(BTreeMap::new()) };
    static LOGS: RefCell<BTreeMap<u32, Arc<BrowserTableDeveloperLog>>> = const { RefCell::new(BTreeMap::new()) };
}

fn next() -> u32 {
    NEXT.with(|next| {
        let mut next = next.borrow_mut();
        let id = *next;
        *next += 1;
        id
    })
}

fn refused(error: impl std::fmt::Debug) -> JsValue {
    JsValue::from_str(&text(error))
}

fn session(id: u32) -> Result<Option<Arc<BrowserTableSession>>, JsValue> {
    if id == 0 {
        return Ok(None);
    }
    SESSIONS
        .with(|sessions| sessions.borrow().get(&id).cloned())
        .map(Some)
        .ok_or_else(|| JsValue::from_str("no such session"))
}

fn review(id: u32) -> Result<Option<Arc<BrowserTableReview>>, JsValue> {
    if id == 0 {
        return Ok(None);
    }
    REVIEWS
        .with(|reviews| reviews.borrow().get(&id).cloned())
        .map(Some)
        .ok_or_else(|| JsValue::from_str("no such review"))
}

fn invitation(id: u32) -> Result<Option<Arc<BrowserTableInvitationReview>>, JsValue> {
    if id == 0 {
        return Ok(None);
    }
    INVITATIONS
        .with(|invitations| invitations.borrow().get(&id).cloned())
        .map(Some)
        .ok_or_else(|| JsValue::from_str("no such invitation"))
}

fn decisions(id: u32) -> Result<Option<Arc<BrowserTableInvitationDecisions>>, JsValue> {
    if id == 0 {
        return Ok(None);
    }
    DECISIONS
        .with(|journals| journals.borrow().get(&id).cloned())
        .map(Some)
        .ok_or_else(|| JsValue::from_str("no such decision journal"))
}

/// A host handle, where zero means none accompanies the request.
fn handle(value: i32) -> Option<i32> {
    (value != 0).then_some(value)
}

fn start(request: &[u8], given: Given) -> Result<u32, JsValue> {
    let started = AppJob::start(request, given);
    tick();
    let job = started.map_err(refused)?;
    let id = next();
    JOBS.with(|jobs| {
        jobs.borrow_mut().insert(
            id,
            Job {
                job: Some(job),
                reply: None,
                beside: None,
            },
        )
    });
    Ok(id)
}

/// Start a request that opens or creates a table in `home`; `custody` is the
/// handle of its deposited custody.
#[wasm_bindgen]
pub fn app_start_lifecycle(request: Vec<u8>, home: String, custody: i32) -> Result<u32, JsValue> {
    let given = Given {
        home: Some(home),
        handle: Some(custody),
        ..Given::default()
    };
    start(&request, given)
}

/// Start a request that restores a table into `home` from its recovery
/// file: `custody` is the handle of the deposited custody and `archive` the
/// handle of the file.
#[wasm_bindgen]
pub fn app_start_restore(
    request: Vec<u8>,
    home: String,
    custody: i32,
    archive: i32,
) -> Result<u32, JsValue> {
    let given = Given {
        home: Some(home),
        handle: Some(custody),
        destination: Some(archive),
        ..Given::default()
    };
    start(&request, given)
}

/// How far a restore got: 0 nothing was started, 1 installing may have
/// started, 2 it completed. A restore refused before its job existed started
/// nothing.
#[wasm_bindgen]
pub fn app_restore_outcome(job: u32) -> Result<u8, JsValue> {
    use crate::wallet::BrowserTableRestoreOutcome as Outcome;
    let outcome = JOBS.with(|jobs| {
        jobs.borrow()
            .get(&job)
            .and_then(|entry| entry.job.as_ref())
            .and_then(AppJob::restore_outcome)
    });
    match outcome {
        None | Some(Ok(Outcome::NotStarted)) => Ok(0),
        Some(Ok(Outcome::MayHaveStarted)) => Ok(1),
        Some(Ok(Outcome::Completed)) => Ok(2),
        Some(Err(error)) => Err(JsValue::from_str(&app_worker::refusal_text(&error))),
    }
}

/// Start a request on a session; `review` is zero or the live review the
/// request's review label stands for.
#[wasm_bindgen]
pub fn app_start(request: Vec<u8>, session_id: u32, review_id: u32) -> Result<u32, JsValue> {
    let given = Given {
        session: session(session_id)?,
        review: review(review_id)?,
        now: Some(now()),
        ..Given::default()
    };
    start(&request, given)
}

/// Start an archive request on a session; `file` is the handle of the file it
/// reads, or of the empty one it writes.
#[wasm_bindgen]
pub fn app_start_archive(request: Vec<u8>, session_id: u32, file: i32) -> Result<u32, JsValue> {
    let given = Given {
        session: session(session_id)?,
        handle: Some(file),
        ..Given::default()
    };
    start(&request, given)
}

/// Start a request that opens an invitation file. `source` is the file's
/// handle and `destination` an empty one for the engine's private copy.
#[wasm_bindgen]
pub fn app_start_invitation_open(
    request: Vec<u8>,
    source: i32,
    destination: i32,
) -> Result<u32, JsValue> {
    let given = Given {
        handle: Some(source),
        destination: Some(destination),
        ..Given::default()
    };
    start(&request, given)
}

/// Start a request that opens the invitation decision journal in `home`;
/// `custody` is the handle of its deposited custody.
#[wasm_bindgen]
pub fn app_start_decisions_open(
    request: Vec<u8>,
    home: String,
    custody: i32,
) -> Result<u32, JsValue> {
    let given = Given {
        home: Some(home),
        handle: Some(custody),
        ..Given::default()
    };
    start(&request, given)
}

/// Start an invitation request on what it acts on: an invitation review, the
/// decision journal, a session; zero for each it does not use. Installing an
/// accepted table also takes the table's `home` and the handle of its custody.
#[wasm_bindgen]
pub fn app_start_invitation(
    request: Vec<u8>,
    invitation_id: u32,
    decisions_id: u32,
    session_id: u32,
    home: Option<String>,
    custody: i32,
) -> Result<u32, JsValue> {
    let given = Given {
        invitation: invitation(invitation_id)?,
        decisions: decisions(decisions_id)?,
        session: session(session_id)?,
        home,
        handle: handle(custody),
        ..Given::default()
    };
    start(&request, given)
}

/// Answer a read at once: on a session, or an invitation review's own read.
/// Returns a finished job: its reply is taken with `app_poll`, like any other.
#[wasm_bindgen]
pub fn app_now(request: Vec<u8>, session_id: u32) -> Result<u32, JsValue> {
    let given = Given {
        session: session(session_id)?,
        ..Given::default()
    };
    answer(&request, given)
}

/// Answer an invitation review's own read at once.
#[wasm_bindgen]
pub fn app_invitation_now(request: Vec<u8>, invitation_id: u32) -> Result<u32, JsValue> {
    let given = Given {
        invitation: invitation(invitation_id)?,
        ..Given::default()
    };
    answer(&request, given)
}

fn answer(request: &[u8], given: Given) -> Result<u32, JsValue> {
    let answered = app_worker::now(request, given);
    tick();
    let mut finished = answered.map_err(refused)?;
    let id = next();
    JOBS.with(|jobs| {
        jobs.borrow_mut().insert(
            id,
            Job {
                job: None,
                reply: Some(std::mem::take(&mut finished.reply)),
                beside: Some(finished),
            },
        )
    });
    Ok(id)
}

/// The reply's JSON once the job has finished; nothing while it works.
#[wasm_bindgen]
pub fn app_poll(job: u32) -> Result<Option<Vec<u8>>, JsValue> {
    let polled = JOBS.with(|jobs| {
        let mut jobs = jobs.borrow_mut();
        let entry = jobs
            .get_mut(&job)
            .ok_or_else(|| JsValue::from_str("no such job"))?;
        if let Some(reply) = entry.reply.take() {
            return Ok(Some(reply));
        }
        if entry.beside.is_some() {
            return Err(JsValue::from_str("this job's reply was already taken"));
        }
        let Some(working) = entry.job.as_ref() else {
            return Err(JsValue::from_str("this job's reply was already taken"));
        };
        let finished = working.poll().map_err(refused)?;
        Ok(finished.map(|mut finished| {
            let reply = std::mem::take(&mut finished.reply);
            entry.beside = Some(finished);
            reply
        }))
    });
    tick();
    polled
}

fn beside<T>(job: u32, take: impl FnOnce(&mut Finished) -> Option<T>) -> Option<T> {
    JOBS.with(|jobs| {
        jobs.borrow_mut()
            .get_mut(&job)
            .and_then(|entry| entry.beside.as_mut())
            .and_then(take)
    })
}

/// The session a finished request produced (opening, creating, or installing
/// an accepted invitation), or zero.
#[wasm_bindgen]
pub fn app_session(job: u32) -> u32 {
    beside(job, |finished| finished.session.take()).map_or(0, |session| {
        let id = next();
        SESSIONS.with(|sessions| sessions.borrow_mut().insert(id, session));
        id
    })
}

/// The live review behind a finished request's review facts, or zero.
#[wasm_bindgen]
pub fn app_review(job: u32) -> u32 {
    beside(job, |finished| finished.review.take()).map_or(0, |review| {
        let id = next();
        REVIEWS.with(|reviews| reviews.borrow_mut().insert(id, review));
        id
    })
}

/// The invitation review a finished "open invitation" request produced, or zero.
#[wasm_bindgen]
pub fn app_invitation(job: u32) -> u32 {
    beside(job, |finished| finished.invitation.take()).map_or(0, |review| {
        let id = next();
        INVITATIONS.with(|invitations| invitations.borrow_mut().insert(id, review));
        id
    })
}

/// The decision journal a finished "open decisions" request produced, or zero.
#[wasm_bindgen]
pub fn app_decisions(job: u32) -> u32 {
    beside(job, |finished| finished.decisions.take()).map_or(0, |journal| {
        let id = next();
        DECISIONS.with(|journals| journals.borrow_mut().insert(id, journal));
        id
    })
}

/// The private words behind a finished request's empty "ready" reply.
#[wasm_bindgen]
pub fn app_words(job: u32) -> Option<Vec<String>> {
    beside(job, |finished| finished.words.take())
}

/// Behind a finished request's fault reply: the engine's refusal as
/// `Category|detail`.
#[wasm_bindgen]
pub fn app_refusal(job: u32) -> Option<String> {
    beside(job, |finished| finished.refusal.take())
}

/// Ask a job to stop. Its reply still arrives through `app_poll`.
#[wasm_bindgen]
pub fn app_cancel(job: u32) {
    JOBS.with(|jobs| {
        if let Some(working) = jobs.borrow().get(&job).and_then(|entry| entry.job.as_ref()) {
            working.cancel();
        }
    });
    tick();
}

/// Forget a job and anything it produced that the host did not take.
#[wasm_bindgen]
pub fn app_close(job: u32) {
    drop(JOBS.with(|jobs| jobs.borrow_mut().remove(&job)));
    tick();
}

/// Close a session: drop the worker's reference and finish its retirement.
#[wasm_bindgen]
pub fn app_close_session(id: u32) {
    SESSIONS.with(|sessions| sessions.borrow_mut().remove(&id));
    tick();
}

/// Close a live review.
#[wasm_bindgen]
pub fn app_close_review(id: u32) {
    REVIEWS.with(|reviews| reviews.borrow_mut().remove(&id));
    tick();
}

// The session's execution authority. The native hosts adopt it with handles
// that never expire and end it by revoking the session's own; so does this.

/// Let the session run its saved work.
#[wasm_bindgen]
pub fn app_session_set_execution(id: u32) -> Result<(), JsValue> {
    let session = session(id)?.ok_or_else(|| JsValue::from_str("no such session"))?;
    let adopted = session.set_execution(
        crate::wallet::BrowserExecutionHandle::new(None),
        crate::wallet::BrowserExecutionHandle::new(None),
    );
    tick();
    adopted.map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// Let the session use the network while its screens are visible.
#[wasm_bindgen]
pub fn app_session_set_visible_execution(id: u32) -> Result<(), JsValue> {
    let session = session(id)?.ok_or_else(|| JsValue::from_str("no such session"))?;
    let adopted = session.set_visible_execution(crate::wallet::BrowserExecutionHandle::new(None));
    tick();
    adopted.map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// End the session's saved work.
#[wasm_bindgen]
pub fn app_session_revoke_execution(id: u32) {
    if let Ok(Some(session)) = session(id) {
        session.revoke_execution();
    }
    tick();
}

/// End the session's foreground-only network use.
#[wasm_bindgen]
pub fn app_session_revoke_visible_execution(id: u32) {
    if let Ok(Some(session)) = session(id) {
        session.revoke_visible_execution();
    }
    tick();
}

// Host handles: what the host passes where the native apps pass a descriptor.

/// Deposit custody bytes; the handle is read once, as a pipe is.
#[wasm_bindgen]
pub fn host_deposit_custody(bytes: Vec<u8>) -> Result<i32, JsValue> {
    host_handles::deposit_custody(bytes)
        .map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// Deposit a file's bytes for the engine to read.
#[wasm_bindgen]
pub fn host_deposit_file(bytes: Vec<u8>) -> Result<i32, JsValue> {
    host_handles::deposit_file(bytes)
        .map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// An empty file for the engine to write once.
#[wasm_bindgen]
pub fn host_create_file() -> Result<i32, JsValue> {
    host_handles::create_file()
        .map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// Take what the engine wrote into a file handle.
#[wasm_bindgen]
pub fn host_take_file(handle: i32) -> Result<Vec<u8>, JsValue> {
    host_handles::take_file(handle)
        .map(|bytes| bytes.to_vec())
        .map_err(|error| JsValue::from_str(&app_worker::refusal_text(&error)))
}

/// Drop a handle and whatever it still holds.
#[wasm_bindgen]
pub fn host_release(handle: i32) {
    host_handles::release(handle);
}

// An invitation review and the decision journal: their permission to work and
// their closing, as the native hosts call them.

fn refusal(error: crate::wallet::BrowserError) -> JsValue {
    JsValue::from_str(&app_worker::refusal_text(&error))
}

fn live_invitation(id: u32) -> Result<Arc<BrowserTableInvitationReview>, JsValue> {
    invitation(id)?.ok_or_else(|| JsValue::from_str("no such invitation"))
}

fn live_decisions(id: u32) -> Result<Arc<BrowserTableInvitationDecisions>, JsValue> {
    decisions(id)?.ok_or_else(|| JsValue::from_str("no such decision journal"))
}

/// Let an invitation review check its relays.
#[wasm_bindgen]
pub fn app_invitation_set_execution(id: u32) -> Result<(), JsValue> {
    let adopted =
        live_invitation(id)?.set_execution(crate::wallet::BrowserExecutionHandle::new(None));
    tick();
    adopted.map_err(refusal)
}

/// End an invitation review's permission to work.
#[wasm_bindgen]
pub fn app_invitation_revoke_execution(id: u32) {
    if let Ok(Some(review)) = invitation(id) {
        review.revoke_execution();
    }
    tick();
}

/// Stop an invitation review's relay watching without discarding it.
#[wasm_bindgen]
pub fn app_invitation_pause(id: u32) -> Result<(), JsValue> {
    let paused = live_invitation(id)?.pause_observation();
    tick();
    paused.map_err(refusal)
}

/// End an invitation review: it can no longer act.
#[wasm_bindgen]
pub fn app_invitation_close_review(id: u32) -> Result<(), JsValue> {
    let closed = live_invitation(id)?.close_review();
    tick();
    closed.map_err(refusal)
}

/// Drop the worker's reference to an invitation review.
#[wasm_bindgen]
pub fn app_close_invitation(id: u32) {
    INVITATIONS.with(|invitations| invitations.borrow_mut().remove(&id));
    tick();
}

/// Let the decision journal do its relay work.
#[wasm_bindgen]
pub fn app_decisions_set_execution(id: u32) -> Result<(), JsValue> {
    let adopted =
        live_decisions(id)?.set_execution(crate::wallet::BrowserExecutionHandle::new(None));
    tick();
    adopted.map_err(refusal)
}

/// End the decision journal's permission to work.
#[wasm_bindgen]
pub fn app_decisions_revoke_execution(id: u32) {
    if let Ok(Some(journal)) = decisions(id) {
        journal.revoke_execution();
    }
    tick();
}

/// Drop the worker's reference to the decision journal.
#[wasm_bindgen]
pub fn app_close_decisions(id: u32) {
    DECISIONS.with(|journals| journals.borrow_mut().remove(&id));
    tick();
}

// The developer log: diagnostic history only. It holds no custody and no
// wallet authority, and reading it drives no table.

fn live_log(id: u32) -> Result<Arc<BrowserTableDeveloperLog>, JsValue> {
    LOGS.with(|logs| logs.borrow().get(&id).cloned())
        .ok_or_else(|| JsValue::from_str("no such dev log"))
}

/// Open the developer log kept in `directory`. Opening the same folder again
/// gives the same journal.
#[wasm_bindgen]
pub fn log_open(directory: String) -> Result<u32, JsValue> {
    let opened = BrowserTableDeveloperLog::open(directory);
    tick();
    let log = opened.map_err(refusal)?;
    let id = next();
    LOGS.with(|logs| logs.borrow_mut().insert(id, log));
    Ok(id)
}

/// Record one of the host's own lifecycle events. The engine keeps only the
/// event names it knows.
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn log_host_event(
    log: u32,
    event: String,
    message: String,
    table: Option<String>,
    operation: Option<String>,
    parent: Option<String>,
    root: Option<String>,
    trigger: Option<String>,
    network: Option<String>,
    build: Option<String>,
) -> Result<(), JsValue> {
    live_log(log)?.host_event(
        event, message, table, operation, parent, root, trigger, network, build,
    );
    tick();
    Ok(())
}

/// Answer a developer log request at once. Returns a finished job: its reply
/// is taken with `app_poll`, a page's frames with `app_frames`, an export's
/// files with `app_export`.
#[wasm_bindgen]
pub fn app_diagnostic(request: Vec<u8>, log: u32) -> Result<u32, JsValue> {
    let given = Given {
        log: Some(live_log(log)?),
        ..Given::default()
    };
    answer(&request, given)
}

/// Behind a "page frames" reply: the page's frames, in order, taken once.
#[wasm_bindgen]
pub fn app_frames(job: u32) -> js_sys::Array {
    beside(job, |finished| Some(std::mem::take(&mut finished.frames)))
        .unwrap_or_default()
        .iter()
        .map(|frame| JsValue::from(js_sys::Uint8Array::from(frame.as_slice())))
        .collect()
}

/// Behind an "exported" reply: where the export's files are, taken once. The
/// readable text first, followed by the records and their metadata. The host owns these files.
#[wasm_bindgen]
pub fn app_export(job: u32) -> Option<Vec<String>> {
    beside(job, |finished| finished.export.take()).map(|export| {
        vec![export.text_path, export.jsonl_path, export.metadata_path]
    })
}

/// Give a session the developer log to write its own events to.
#[wasm_bindgen]
pub fn app_session_set_developer_log(session_id: u32, log: u32) -> Result<(), JsValue> {
    let log = live_log(log)?;
    let session = session(session_id)?.ok_or_else(|| JsValue::from_str("no such session"))?;
    session.set_developer_log(log);
    tick();
    Ok(())
}

/// Give an invitation review the developer log.
#[wasm_bindgen]
pub fn app_invitation_set_developer_log(invitation_id: u32, log: u32) -> Result<(), JsValue> {
    live_invitation(invitation_id)?.set_developer_log(live_log(log)?);
    tick();
    Ok(())
}

/// Give the invitation decision journal the developer log.
#[wasm_bindgen]
pub fn app_decisions_set_developer_log(decisions_id: u32, log: u32) -> Result<(), JsValue> {
    live_decisions(decisions_id)?.set_developer_log(live_log(log)?);
    tick();
    Ok(())
}

// A Post-quantum table's wallet lives the life a BDK table's does: opened with the table,
// refreshed by the wallet jobs, projected into the snapshot, and paid through the
// `PreparePayment` command (`crate::wallet::session::p2mr_wallet`). This one direct call
// remains, for the coin list with each coin's coordinates that the snapshot does not carry.

fn live_session(id: u32) -> Result<Arc<BrowserTableSession>, JsValue> {
    session(id)?.ok_or_else(|| JsValue::from_str("no such session"))
}

fn json(value: &impl serde::Serialize) -> Result<String, JsValue> {
    serde_json::to_string(value).map_err(refused)
}

/// The Post-quantum wallet's coins and history as last read from the chain, as JSON. No
/// network.
#[wasm_bindgen]
pub fn app_p2mr_wallet(session_id: u32) -> Result<String, JsValue> {
    let result = live_session(session_id)?.p2mr_wallet();
    tick();
    json(&result.map_err(refusal)?)
}
