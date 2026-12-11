//! The worker side of the application envelope.
//!
//! A host that runs beside the engine in one worker (the browser app) sends a
//! request in the envelope's bounded JSON. This module starts the binding's own
//! job for it and, once that job finishes, answers with the correlated reply.
//! A binding failure becomes the format's `Fault`, in its closed categories.
//!
//! The format carries no session, live review, custody or file. Those stay in
//! the worker: the host passes them beside the request ([`Given`]) and receives
//! new ones beside the reply ([`Finished`]). A label in a request is the host's
//! own bookkeeping for the object it passed; nothing here looks one up.
//!
//! Nothing here adds authority: every request runs the same job, under the
//! same execution rules, that the native hosts construct directly.
use super::*;
use roundtable::app::bridge::envelope::{
    self, screen, ArchiveResult, DiagnosticAction, DiagnosticResult, FactorySetupAction,
    FactorySetupResult, InvitationAction, InvitationResult, OpeningFacts, PublicReadResult,
    Request, RequestBody, Response, ResponseBody, ReviewFacts, Screen, SessionLifecycleAction,
    SessionLifecycleResult,
};
use roundtable::app::bridge::Unsigned64;
use roundtable::app::diagnostic::transfer;
use roundtable::app::failure::{ExecutionStatus, OperationFailure};
use roundtable::app::invitation::ReferenceNetwork;
use roundtable::app::local::{Action, StateResult};
use roundtable::app::{self, bridge::Signed64};

/// What a request names but the format cannot carry.
#[derive(Default)]
pub struct Given {
    /// The session a session request addresses.
    pub session: Option<Arc<BrowserTableSession>>,
    /// The live review a command's `review` label stands for.
    pub review: Option<Arc<BrowserTableReview>>,
    /// The table's home folder, for a lifecycle request.
    pub home: Option<String>,
    /// A host handle (`host_handles`): deposited custody for a request that
    /// opens, creates or installs, the file for an archive request, the
    /// invitation file for a request that opens one.
    pub handle: Option<i32>,
    /// A second host handle: the private copy an opened invitation is kept
    /// in, or the recovery file a restore reads.
    pub destination: Option<i32>,
    /// The live invitation review an invitation request acts on.
    pub invitation: Option<Arc<BrowserTableInvitationReview>>,
    /// The invitation decision journal an invitation request acts on.
    pub decisions: Option<Arc<BrowserTableInvitationDecisions>>,
    /// The host's clock in seconds, for a request that carries none.
    pub now: Option<u64>,
    /// The developer log a diagnostic request reads or changes.
    pub log: Option<Arc<BrowserTableDeveloperLog>>,
}

/// A finished request: its reply, and what it produced beside the reply.
pub struct Finished {
    /// The encoded reply, correlated to its request.
    pub reply: Vec<u8>,
    /// The session a lifecycle request opened or created, or an accepted
    /// invitation installed.
    pub session: Option<Arc<BrowserTableSession>>,
    /// The live review behind the reply's review facts.
    pub review: Option<Arc<BrowserTableReview>>,
    /// The invitation review an "invitation opened" reply stands for.
    pub invitation: Option<Arc<BrowserTableInvitationReview>>,
    /// The decision journal a "decisions opened" reply stands for.
    pub decisions: Option<Arc<BrowserTableInvitationDecisions>>,
    /// The private words behind a `PrivateReady` reply.
    pub words: Option<Vec<String>>,
    /// Behind a "page frames" reply: the developer log page, as the frames the
    /// reply declares. The host assembles them against its own request.
    pub frames: Vec<Vec<u8>>,
    /// Behind an "exported" reply: where the engine wrote the export's files.
    /// The host owns them from here, and deletes them when it is done.
    pub export: Option<BrowserTableDeveloperLogExport>,
    /// Behind a `Fault` reply: the binding's own refusal as `Category|detail`
    /// ([`refusal_text`]). The format's fault carries the category alone; a
    /// host in the same worker handles the refusal as the native hosts do,
    /// detail included.
    pub refusal: Option<String>,
}

enum Running {
    Open(Arc<BrowserTableOpenJob>),
    Create(Arc<BrowserTableCreateJob>),
    Restore(Arc<BrowserTableRestoreJob>),
    Local(Arc<BrowserTableLocalActionJob>),
    Relay(Arc<BrowserTableRelayJob>),
    Wallet(Arc<BrowserTableWalletJob>),
    Archive(Arc<BrowserTableArchiveJob>),
    Command(Arc<BrowserTableCommandJob>),
    Query(Arc<BrowserTableQueryJob>),
    InvitationOpen(Arc<BrowserTableInvitationOpenJob>),
    DecisionsOpen(Arc<BrowserTableInvitationDecisionsOpenJob>),
    Observation(Arc<BrowserTableInvitationObservationJob>),
    Decision(Arc<BrowserTableInvitationDecisionJob>),
    Installation(Arc<BrowserTableInvitationInstallationJob>),
    Notifications(Arc<BrowserTableInvitationNotificationsJob>),
    InvitationRelay(Arc<BrowserTableInvitationRelayJob>),
    Ownership(Arc<BrowserTableInvitationOwnershipJob>),
    /// The request was refused before any job existed.
    Refused(OperationFailure, Option<String>),
}

/// One admitted request and the binding job performing it.
pub struct AppJob {
    request: Request,
    running: Running,
}

impl AppJob {
    /// Decode and bound the request, then start its job. A request the
    /// binding refuses still gets a job, whose reply is the `Fault`.
    ///
    /// # Errors
    /// The envelope's own rejection of a malformed or oversized request.
    pub fn start(request: &[u8], given: Given) -> Result<Self, envelope::Error> {
        let request = Request::decode(request)?;
        let running = begin(&request, given)
            .unwrap_or_else(|error| Running::Refused(failure(&error), Some(refusal_text(&error))));
        Ok(Self { request, running })
    }

    /// The reply once the job has finished; `None` while it is still working.
    ///
    /// # Errors
    /// Only if the reply itself cannot be formed for this request.
    pub fn poll(&self) -> Result<Option<Finished>, envelope::Error> {
        let mut finished = Finished::empty();
        let body = match self.result(&mut finished) {
            Ok(None) => return Ok(None),
            Ok(Some(body)) => body,
            Err(error) => fault(&self.request, &error, &mut finished),
        };
        seal(&self.request, body, finished).map(Some)
    }

    /// For a restore: whether installing the table may have started. A failed
    /// restore that never started left nothing behind; one that may have
    /// started must be reopened, not repeated. `None` for any other request,
    /// and for a restore the binding refused before its job existed.
    pub fn restore_outcome(&self) -> Option<Result<BrowserTableRestoreOutcome, BrowserError>> {
        match &self.running {
            Running::Restore(job) => Some(job.outcome()),
            _ => None,
        }
    }

    /// Ask the job to stop. Its reply, if any, still arrives through `poll`.
    pub fn cancel(&self) {
        match &self.running {
            Running::Open(job) => job.cancel(),
            Running::Create(job) => job.cancel(),
            Running::Restore(job) => job.cancel(),
            Running::Local(job) => job.cancel(),
            Running::Relay(job) => job.cancel(),
            Running::Wallet(job) => job.cancel(),
            Running::Archive(job) => job.cancel(),
            Running::Command(job) => job.cancel(),
            Running::Query(job) => job.cancel(),
            Running::InvitationOpen(job) => job.cancel(),
            Running::DecisionsOpen(job) => job.cancel(),
            Running::Observation(job) => job.cancel(),
            Running::Decision(job) => job.cancel(),
            Running::Installation(job) => job.cancel(),
            Running::Notifications(job) => job.cancel(),
            Running::InvitationRelay(job) => job.cancel(),
            Running::Ownership(job) => job.cancel(),
            Running::Refused(..) => {}
        }
    }

    fn result(&self, finished: &mut Finished) -> Result<Option<ResponseBody>, BrowserError> {
        Ok(match &self.running {
            Running::Refused(failure, text) => {
                finished.refusal.clone_from(text);
                Some(ResponseBody::Fault(failure.clone()))
            }
            Running::Open(job) => job.poll()?.map(|session| {
                finished.session = Some(session);
                ResponseBody::SessionLifecycle(SessionLifecycleResult::Opened { present: true })
            }),
            Running::Create(job) => job.poll()?.map(|session| {
                finished.session = Some(session);
                ResponseBody::SessionLifecycle(SessionLifecycleResult::Created {})
            }),
            Running::Restore(job) => job.poll()?.map(|session| {
                finished.session = Some(session);
                ResponseBody::SessionLifecycle(SessionLifecycleResult::Restored {})
            }),
            Running::Relay(job) => job
                .poll()?
                .map(|snapshot| ResponseBody::Relay(Box::new(snapshot))),
            Running::Wallet(job) => job
                .poll()?
                .map(|snapshot| ResponseBody::Wallet(Box::new(snapshot))),
            Running::Archive(job) => {
                let RequestBody::Archive { file, .. } = &self.request.body else {
                    return Err(invalid("archive job without an archive request"));
                };
                job.poll()?.map(|result| ResponseBody::Archive {
                    file: file.clone(),
                    result: match result {
                        BrowserTableArchiveResult::Saved => ArchiveResult::Saved,
                        BrowserTableArchiveResult::Matched { sha256 } => {
                            ArchiveResult::Matched { sha256 }
                        }
                        BrowserTableArchiveResult::Verified { snapshot } => {
                            ArchiveResult::Verified {
                                snapshot: Box::new(snapshot),
                            }
                        }
                    },
                })
            }
            Running::Command(job) => job.poll()?.map(|outcome| ResponseBody::Command {
                outcome: app::CommandOutcome::from(outcome).into(),
                failure: None,
            }),
            Running::Query(job) => match job.poll()? {
                None => None,
                Some(BrowserTableQueryResult::CommandOutcome { outcome, .. }) => {
                    Some(ResponseBody::Command {
                        outcome: app::CommandOutcome::from(outcome).into(),
                        failure: None,
                    })
                }
                Some(BrowserTableQueryResult::CommandFailure {
                    operation_id,
                    failure,
                }) => Some(ResponseBody::Failure {
                    operation_id,
                    failure: failure.map(|failure| app::CommandFailure::from(failure).into()),
                }),
                Some(BrowserTableQueryResult::PreparationReview {
                    operation_id,
                    review,
                }) => {
                    let facts = match &review {
                        Some(review) => Some(Box::new(self.review_facts(review)?)),
                        None => None,
                    };
                    finished.review = review;
                    Some(ResponseBody::Prepared {
                        operation_id,
                        review: facts,
                    })
                }
            },
            Running::Local(job) => match job.poll()? {
                None => None,
                Some(result) => Some(self.local(result, finished)?),
            },
            Running::InvitationOpen(job) => job.poll()?.map(|review| {
                finished.invitation = Some(review);
                ResponseBody::FactorySetup(FactorySetupResult::InvitationOpened {})
            }),
            Running::DecisionsOpen(job) => job.poll()?.map(|decisions| {
                finished.decisions = Some(decisions);
                ResponseBody::FactorySetup(FactorySetupResult::DecisionsOpened { present: true })
            }),
            Running::Observation(job) => job.poll()?.map(invitation_snapshot),
            Running::Decision(job) => job.poll()?.map(invitation_snapshot),
            Running::Installation(job) => match job.poll()? {
                None => None,
                Some(BrowserTableInvitationInstallationResult::Pending { pending }) => {
                    Some(invitation_result(InvitationResult::Pending {
                        pending: pending.map(Into::into),
                    }))
                }
                Some(BrowserTableInvitationInstallationResult::Installed { session }) => {
                    let RequestBody::Invitation {
                        action: InvitationAction::CompleteAcceptance { decision_id },
                        ..
                    } = &self.request.body
                    else {
                        return Err(invalid("an installation without its request"));
                    };
                    finished.session = Some(session);
                    Some(invitation_result(InvitationResult::Installed {
                        decision_id: decision_id.clone(),
                    }))
                }
            },
            Running::Notifications(job) => job.poll()?.map(invitation_notices),
            Running::InvitationRelay(job) => job.poll()?.map(invitation_notices),
            Running::Ownership(job) => job
                .poll()?
                .map(|result| invitation_result(InvitationResult::Ownership(result))),
        })
    }

    /// The public facts of a live review. The label is this request's own
    /// digest: a valid label that names nothing the host could look up.
    fn review_facts(&self, review: &BrowserTableReview) -> Result<ReviewFacts, BrowserError> {
        Ok(ReviewFacts {
            reference: self
                .request
                .correlation_digest()
                .map_err(|_| invalid("request cannot be correlated"))?,
            payment: review.payment(),
            detail: Some(review.detail()),
        })
    }

    fn local(
        &self,
        result: BrowserTableLocalActionResult,
        finished: &mut Finished,
    ) -> Result<ResponseBody, BrowserError> {
        use BrowserTableLocalActionResult as R;
        let mismatch = || invalid("local action result kind mismatch");
        Ok(match (&self.request.body, result) {
            (RequestBody::LocalState { .. }, R::Snapshot { snapshot }) => {
                ResponseBody::LocalState(Box::new(StateResult::Snapshot { snapshot }))
            }
            (RequestBody::LocalState { .. }, R::Repair { status }) => {
                ResponseBody::LocalState(Box::new(StateResult::Repair { status }))
            }
            (RequestBody::PrivateRead { .. }, R::SoftwareCustodyWords { words }) => {
                finished.words = Some(words);
                ResponseBody::PrivateReady {}
            }
            (RequestBody::PublicRead { .. }, R::PublicDescriptors { descriptors }) => {
                ResponseBody::PublicRead(Box::new(PublicReadResult::Descriptors {
                    external_descriptor: descriptors.external_descriptor,
                    external_checksum: descriptors.external_checksum,
                    internal_descriptor: descriptors.internal_descriptor,
                    internal_checksum: descriptors.internal_checksum,
                }))
            }
            (RequestBody::PublicRead { .. }, R::PublicAgreement { bytes }) => {
                ResponseBody::PublicRead(Box::new(PublicReadResult::Agreement { bytes }))
            }
            (RequestBody::PublicRead { .. }, R::InvitationDiagnostics { diagnostics }) => {
                ResponseBody::PublicRead(Box::new(PublicReadResult::Diagnostics {
                    diagnostics: invitation_diagnostics(diagnostics)?,
                }))
            }
            (RequestBody::Opening { .. }, R::OpenedProposal { opening }) => {
                let facts = match &opening.review {
                    Some(review) => Some(self.review_facts(review)?),
                    None => None,
                };
                finished.review = opening.review;
                ResponseBody::Opening(Box::new(OpeningFacts {
                    txid: envelope::Label::new(opening.txid)
                        .map_err(|_| invalid("proposal id is not a transaction id"))?,
                    settled: opening.settled,
                    detail: opening.detail,
                    review: facts,
                    needs_wallet_refresh: opening.needs_wallet_refresh,
                }))
            }
            (RequestBody::ProposalQuery { .. }, R::ProposalQuery { result }) => {
                ResponseBody::ProposalQuery(Box::new(result))
            }
            (RequestBody::Screen { .. }, R::ScreenProjection { screen }) => {
                let diagnostics = screen.diagnostics.map(invitation_diagnostics).transpose()?;
                ResponseBody::Screen(match screen.projection {
                    Some(projection) => Screen::Ready {
                        projection: Box::new(projection),
                        diagnostics,
                    },
                    None => Screen::Pending {
                        snapshot: Box::new(screen.snapshot),
                        diagnostics,
                    },
                })
            }

            _ => return Err(mismatch()),
        })
    }
}

impl Finished {
    fn empty() -> Self {
        Self {
            reply: Vec::new(),
            session: None,
            review: None,
            invitation: None,
            decisions: None,
            words: None,
            frames: Vec::new(),
            export: None,
            refusal: None,
        }
    }
}

fn invitation_result(result: InvitationResult) -> ResponseBody {
    ResponseBody::Invitation(Box::new(result))
}

fn invitation_snapshot(snapshot: BrowserTableInvitationSnapshot) -> ResponseBody {
    invitation_result(InvitationResult::Snapshot(Box::new(snapshot.into())))
}

fn invitation_notices(snapshot: BrowserTableNotificationSnapshot) -> ResponseBody {
    invitation_result(InvitationResult::Notifications(Box::new(snapshot.into())))
}

/// A refusal as its reply body, its detail kept beside the reply. A busy
/// screen read is the format's `Deferred` screen, not a fault.
fn fault(request: &Request, error: &BrowserError, finished: &mut Finished) -> ResponseBody {
    let failure = failure(error);
    if matches!(request.body, RequestBody::Screen { .. })
        && failure
            == (OperationFailure::Execution {
                status: ExecutionStatus::Deferred,
            })
    {
        return ResponseBody::Screen(Screen::Deferred);
    }
    finished.refusal = Some(refusal_text(error));
    ResponseBody::Fault(failure)
}

/// Correlate and encode the reply. A result the format refuses is reported as
/// the engine's fault, never delivered in part.
fn seal(
    request: &Request,
    body: ResponseBody,
    mut finished: Finished,
) -> Result<Finished, envelope::Error> {
    match Response::for_request(request, body).and_then(|reply| reply.encode()) {
        Ok(reply) => finished.reply = reply,
        Err(_) => {
            finished = Finished::empty();
            finished.reply =
                Response::for_request(request, ResponseBody::Fault(OperationFailure::Internal))?
                    .encode()?;
        }
    }
    Ok(finished)
}

/// Answer a read at once, through the binding's own immediate calls: the
/// table's state, a proposal query, the screen's projection, the invitation
/// diagnostics, or the developer log. Where a job would wait for the table,
/// these answer that it is busy, as they do for the native hosts' screens.
///
/// # Errors
/// The envelope's own rejection of a malformed or oversized request.
pub fn now(request: &[u8], given: Given) -> Result<Finished, envelope::Error> {
    let request = Request::decode(request)?;
    let mut finished = Finished::empty();
    let answer = match &request.body {
        RequestBody::Diagnostic { action, .. } => {
            diagnostic(&request, action, &given, &mut finished)
        }
        _ => immediate(&request, &given),
    };
    let body = match answer {
        Ok(body) => body,
        Err(error) => {
            // Nothing half-made leaves beside a fault. An export the engine
            // already wrote has no owner now; its files are removed.
            if let Some(export) = finished.export.take() {
                discard_export(&export);
            }
            finished.frames.clear();
            fault(&request, &error, &mut finished)
        }
    };
    seal(&request, body, finished)
}

/// Answer one developer log request on the log the host passed beside it.
/// The log is diagnostic history only: it holds no custody and no wallet
/// authority, and reading it drives no table.
fn diagnostic(
    request: &Request,
    action: &DiagnosticAction,
    given: &Given,
    finished: &mut Finished,
) -> Result<ResponseBody, BrowserError> {
    let log = given
        .log
        .as_ref()
        .ok_or_else(|| invalid("this request needs dev logs"))?;
    Ok(ResponseBody::Diagnostic(match action {
        DiagnosticAction::Query { query } => {
            let page = log.query(query.clone())?;
            let label = request
                .correlation_digest()
                .map_err(|_| invalid("request cannot be correlated"))?;
            let unsendable = |_| invalid("the dev logs page could not be sent");
            let mut sender = transfer::Sender::new(label.clone(), page).map_err(unsendable)?;
            // The sender ends with its `End` frame; asking again is refused.
            loop {
                match sender.next_frame() {
                    Ok(frame) => finished.frames.push(frame),
                    Err(envelope::Error::Consumed) if !finished.frames.is_empty() => break,
                    Err(error) => return Err(unsendable(error)),
                }
            }
            DiagnosticResult::PageFrames {
                transfer: label,
                frame_count: u32::try_from(finished.frames.len())
                    .map_err(|_| invalid("the dev logs page is too large"))?,
            }
        }
        DiagnosticAction::Capture {
            level,
            table_context,
            categories,
        } => DiagnosticResult::Capture {
            capture: log.set_capture(
                *level,
                table_context.clone(),
                categories.clone(),
                DIAGNOSTIC_CAPTURE_SECONDS,
            ),
        },
        DiagnosticAction::Export { query } => {
            let export = log.export_history(query.clone())?;
            let result = DiagnosticResult::Export {
                record_count: Unsigned64::new(export.record_count),
                high_water: Unsigned64::new(export.high_water),
            };
            finished.export = Some(export);
            result
        }
        DiagnosticAction::Flush { timeout_ms } => DiagnosticResult::Flushed {
            completed: log.flush(*timeout_ms),
        },
    }))
}

/// How long extra capture lasts once asked for: the ten minutes the native
/// hosts ask for.
const DIAGNOSTIC_CAPTURE_SECONDS: u32 = 600;

/// Remove an export's own files, and its folder once empty. Only the copies
/// the export wrote: the retained journal is never a target.
fn discard_export(export: &BrowserTableDeveloperLogExport) {
    let files = [&export.text_path, &export.jsonl_path, &export.metadata_path];
    for path in files {
        let _ = crate::wallet::os::fs::remove_file(path);
    }
    if let Some(folder) = std::path::Path::new(&export.metadata_path).parent() {
        let _ = crate::wallet::os::fs::remove_dir(folder);
    }
}

fn immediate(request: &Request, given: &Given) -> Result<ResponseBody, BrowserError> {
    use app::local::{ProposalQuery as Q, ProposalQueryResult as R};
    // An invitation review's own reads: its facts, and starting a check, which
    // only records the member's intent.
    if let RequestBody::Invitation { action, .. } = &request.body {
        let review = given
            .invitation
            .as_ref()
            .ok_or_else(|| invalid("this request needs its invitation"))?;
        return Ok(invitation_snapshot(match action {
            InvitationAction::ReviewSnapshot => review.snapshot()?,
            InvitationAction::StartCheck {
                episode_id,
                requested_at_seconds,
                remaining_millis,
            } => review.start_check(
                episode_id.get(),
                requested_at_seconds.get(),
                remaining_millis.get(),
            )?,
            _ => return Err(invalid("this request has no immediate answer")),
        }));
    }
    let session = given
        .session
        .as_ref()
        .ok_or_else(|| invalid("this request needs its session"))?;
    Ok(match &request.body {
        RequestBody::LocalState {
            action: Action::Snapshot,
            ..
        } => ResponseBody::LocalState(Box::new(StateResult::Snapshot {
            snapshot: session.snapshot()?,
        })),
        RequestBody::ProposalQuery { query, now } => {
            let now = now.get();
            ResponseBody::ProposalQuery(Box::new(match query.clone() {
                Q::Page { cursor, limit } => R::Page {
                    page: session.proposal_page(cursor, limit, now)?,
                },
                Q::Window {
                    anchor,
                    direction,
                    limit,
                } => R::Window {
                    window: session.proposal_window(anchor, direction, limit, now)?,
                },
                Q::DismissedWindow {
                    anchor,
                    direction,
                    limit,
                } => R::Window {
                    window: session.dismissed_proposal_window(anchor, direction, limit, now)?,
                },
                Q::Detail { txid } => R::Detail {
                    detail: session.proposal_detail(txid, now)?,
                },
                Q::Overlaps {
                    txid,
                    cursor,
                    limit,
                } => R::Page {
                    page: session.proposal_overlaps(txid, cursor, limit, now)?,
                },
            }))
        }
        // The screen's projection, as the native hosts ask for it: the newest
        // 32 proposals before no anchor. A busy table defers the screen.
        RequestBody::Screen { selected_txid, now } => {
            let projection = session.try_project(
                None,
                selected_txid.as_ref().map(|txid| txid.as_str().to_owned()),
                BrowserTablePageDirection::Before,
                32,
                now.get(),
            )?;
            ResponseBody::Screen(match projection {
                Some(projection) => Screen::Ready {
                    projection: Box::new(projection),
                    diagnostics: None,
                },
                None => Screen::Deferred,
            })
        }
        RequestBody::PublicRead {
            action: Action::InvitationDiagnostics,
            ..
        } => ResponseBody::PublicRead(Box::new(PublicReadResult::Diagnostics {
            diagnostics: invitation_diagnostics(session.try_invitation_diagnostics()?)?,
        })),
        _ => return Err(invalid("this request has no immediate answer")),
    })
}

fn begin(request: &Request, given: Given) -> Result<Running, BrowserError> {
    let session = || {
        given
            .session
            .clone()
            .ok_or_else(|| invalid("this request needs its session"))
    };
    let budget = |ms: u64| crate::wallet::BrowserExecutionHandle::new(Some(ms));
    Ok(match &request.body {
        RequestBody::SessionLifecycle { action, now, .. } => {
            let home = given
                .home
                .clone()
                .ok_or_else(|| invalid("a lifecycle request needs the table's home"))?;
            let custody = given
                .handle
                .ok_or_else(|| invalid("a lifecycle request needs custody"))?;
            match action {
                SessionLifecycleAction::Open { budget_ms } => Running::Open(
                    BrowserTableOpenJob::new(home, custody, now.get(), budget(budget_ms.get()))?,
                ),
                SessionLifecycleAction::CreateSoftware {
                    network,
                    wallet_kind,
                    name,
                    own_label,
                    members,
                    threshold,
                    formation,
                    wallet,
                } => Running::Create(BrowserTableCreateJob::new(
                    home,
                    match network {
                        ReferenceNetwork::Signet => crate::wallet::BrowserNetwork::Signet,
                        ReferenceNetwork::Mutinynet => crate::wallet::BrowserNetwork::Mutinynet,
                        ReferenceNetwork::Regtest => crate::wallet::BrowserNetwork::Regtest,
                        ReferenceNetwork::Shrincsnet => crate::wallet::BrowserNetwork::Shrincsnet,
                    },
                    custody,
                    name.clone(),
                    own_label.clone(),
                    *members,
                    *threshold,
                    formation.clone(),
                    wallet.clone(),
                    now.get(),
                    *wallet_kind,
                    crate::wallet::BrowserExecutionHandle::new(None),
                )?),
                SessionLifecycleAction::Restore => Running::Restore(BrowserTableRestoreJob::new(
                    home,
                    custody,
                    given
                        .destination
                        .ok_or_else(|| invalid("a restore needs its recovery file"))?,
                    now.get(),
                    crate::wallet::BrowserExecutionHandle::new(None),
                )?),
            }
        }
        RequestBody::LocalState {
            action,
            now,
            budget_ms,
        } => Running::Local(match budget_ms {
            Some(ms) => BrowserTableLocalActionJob::with_request(
                session()?,
                action.clone(),
                now.get(),
                budget(ms.get()),
            )?,
            None => BrowserTableLocalActionJob::new(session()?, action.clone(), now.get())?,
        }),
        RequestBody::PrivateRead {
            action,
            now,
            budget_ms,
        }
        | RequestBody::PublicRead {
            action,
            now,
            budget_ms,
        } => Running::Local(BrowserTableLocalActionJob::with_request(
            session()?,
            action.clone(),
            now.get(),
            budget(budget_ms.get()),
        )?),
        RequestBody::Opening {
            action,
            now,
            budget_ms,
        } => {
            let Action::OpenProposal { txid } = action else {
                return Err(invalid("an opening request opens a proposal"));
            };
            Running::Local(BrowserTableLocalActionJob::open_proposal(
                session()?,
                txid.clone(),
                now.get(),
                budget(budget_ms.get()),
                None,
            )?)
        }
        RequestBody::ProposalQuery { query, now } => {
            Running::Local(BrowserTableLocalActionJob::new(
                session()?,
                Action::QueryProposals {
                    query: query.clone(),
                },
                now.get(),
            )?)
        }
        RequestBody::Screen { selected_txid, now } => {
            Running::Local(BrowserTableLocalActionJob::new(
                session()?,
                Action::ProjectScreen {
                    selected_txid: selected_txid.as_ref().map(|txid| txid.as_str().to_owned()),
                },
                now.get(),
            )?)
        }
        RequestBody::Relay { operation, now } => Running::Relay(BrowserTableRelayJob::new(
            session()?,
            operation.clone(),
            now.get(),
            None,
        )?),
        RequestBody::Wallet {
            endpoint,
            operation,
            context,
        } => Running::Wallet(BrowserTableWalletJob::new(
            session()?,
            endpoint.clone(),
            operation.clone(),
            context.clone(),
        )?),
        RequestBody::Archive { action, now, .. } => Running::Archive(BrowserTableArchiveJob::new(
            session()?,
            action.clone(),
            given
                .handle
                .ok_or_else(|| invalid("an archive request needs its file"))?,
            now.get(),
            budget(10_000),
        )?),
        RequestBody::Execute {
            operation_id,
            command,
            review,
        } => {
            if review.is_some() != given.review.is_some() {
                return Err(invalid("the command's review does not accompany it"));
            }
            Running::Command(BrowserTableCommandJob::new(
                session()?,
                operation_id.clone(),
                app::Command::from(command.clone()).into(),
                given.review.clone(),
                given
                    .now
                    .ok_or_else(|| invalid("a command needs the host's clock"))?,
            )?)
        }
        RequestBody::Outcome { operation_id } => Running::Query(BrowserTableQueryJob::new(
            session()?,
            operation_id.clone(),
            BrowserTableQuery::CommandOutcome,
        )?),
        RequestBody::Failure { operation_id } => Running::Query(BrowserTableQueryJob::new(
            session()?,
            operation_id.clone(),
            BrowserTableQuery::CommandFailure,
        )?),
        RequestBody::Preparation { operation_id } => Running::Query(BrowserTableQueryJob::new(
            session()?,
            operation_id.clone(),
            BrowserTableQuery::PreparationReview,
        )?),
        RequestBody::FactorySetup { action, .. } => match action {
            FactorySetupAction::OpenInvitation { network, budget_ms } => {
                Running::InvitationOpen(BrowserTableInvitationOpenJob::new(
                    given
                        .handle
                        .ok_or_else(|| invalid("opening an invitation needs its file"))?,
                    given
                        .destination
                        .ok_or_else(|| invalid("opening an invitation needs its private copy"))?,
                    (*network).into(),
                    budget(budget_ms.get()),
                )?)
            }
            FactorySetupAction::OpenDecisions {
                network, budget_ms, ..
            } => Running::DecisionsOpen(BrowserTableInvitationDecisionsOpenJob::new(
                given
                    .home
                    .clone()
                    .ok_or_else(|| invalid("the decision journal needs its folder"))?,
                given
                    .handle
                    .ok_or_else(|| invalid("the decision journal needs its custody"))?,
                (*network).into(),
                budget(budget_ms.get()),
            )?),
            // The host's own bookkeeping of table attempts; the engine has no part in it.
            FactorySetupAction::StageAttempt { .. } | FactorySetupAction::FreshSetup => {
                Running::Refused(OperationFailure::UnsupportedProfile, None)
            }
        },
        RequestBody::Invitation {
            action,
            now,
            budget_ms,
            ..
        } => invitation(action, now.get(), budget(budget_ms.get()), &given)?,
        // The developer log is answered synchronously.
        RequestBody::Projection | RequestBody::Diagnostic { .. } => {
            Running::Refused(OperationFailure::UnsupportedProfile, None)
        }
    })
}

/// Start the binding's own job for one invitation request, on the review,
/// decision journal and session the host passed beside it.
fn invitation(
    action: &InvitationAction,
    now: u64,
    request: Arc<crate::wallet::BrowserExecutionHandle>,
    given: &Given,
) -> Result<Running, BrowserError> {
    use BrowserTableInvitationDecisionJob as Decision;
    use BrowserTableInvitationInstallationJob as Installation;
    use BrowserTableInvitationNotificationsJob as Notifications;
    use BrowserTableInvitationOwnershipJob as Ownership;
    use InvitationAction as A;
    let review = || {
        given
            .invitation
            .clone()
            .ok_or_else(|| invalid("this request needs its invitation"))
    };
    let decisions = || {
        given
            .decisions
            .clone()
            .ok_or_else(|| invalid("this request needs the decision journal"))
    };
    let session = || {
        given
            .session
            .clone()
            .ok_or_else(|| invalid("this request needs its session"))
    };
    Ok(match action {
        // Answered at once ([`now`]); they have no job.
        A::ReviewSnapshot | A::StartCheck { .. } => {
            return Err(invalid("this request is answered at once"))
        }
        A::Observe => Running::Observation(BrowserTableInvitationObservationJob::new(
            review()?,
            now,
            request,
        )?),
        A::Reconcile => {
            Running::Decision(Decision::reconcile(decisions()?, review()?, now, request)?)
        }
        A::Accept { name } => Running::Decision(Decision::accept_named(
            decisions()?,
            review()?,
            name.clone(),
            now,
            request,
        )?),
        A::Reject => Running::Decision(Decision::reject(decisions()?, review()?, now, request)?),
        A::PersistObservation => Running::Decision(Decision::persist_observation(
            decisions()?,
            review()?,
            now,
            request,
        )?),
        A::PendingAcceptance => {
            Running::Installation(Installation::pending(decisions()?, request)?)
        }
        A::CompleteAcceptance { decision_id } => Running::Installation(Installation::new(
            decisions()?,
            decision_id.as_str().to_owned(),
            given
                .home
                .clone()
                .ok_or_else(|| invalid("installing a table needs its home"))?,
            given
                .handle
                .ok_or_else(|| invalid("installing a table needs custody"))?,
            now,
            request,
        )?),
        A::Notifications => {
            Running::Notifications(Notifications::snapshot(decisions()?, now, request)?)
        }
        A::RetryNotifications {
            context_fingerprint,
        } => Running::Notifications(Notifications::retry(
            decisions()?,
            context_fingerprint.clone(),
            now,
            request,
        )?),
        A::ResumeNotifications => {
            Running::Notifications(Notifications::resume(decisions()?, now, request)?)
        }
        A::DriveNotifications => Running::InvitationRelay(BrowserTableInvitationRelayJob::new(
            decisions()?,
            now,
            request,
        )?),
        A::RegisterSession => {
            Running::Ownership(Ownership::register(decisions()?, session()?, now, request)?)
        }
        A::ReconcileSession => Running::Ownership(Ownership::reconcile(
            decisions()?,
            session()?,
            now,
            request,
        )?),
        A::Retire => Running::Ownership(Ownership::retire(decisions()?, session()?, now, request)?),
        A::PauseNotifications => Running::Ownership(Ownership::pause(decisions()?, request)?),
    })
}

/// The binding's failure in the format's closed categories, as the native
/// hosts classify it. No message text crosses.
fn failure(error: &BrowserError) -> OperationFailure {
    use crate::wallet::BrowserExecutionStatus as S;
    match error {
        BrowserError::InvalidInput { .. } => OperationFailure::InvalidInput,
        BrowserError::Database { .. } => OperationFailure::Database,
        BrowserError::Protocol { .. } => OperationFailure::Protocol,
        BrowserError::UnsupportedProfile { .. } => OperationFailure::UnsupportedProfile,
        BrowserError::Signing { .. } => OperationFailure::Signing,
        BrowserError::Electrum { .. } => OperationFailure::Electrum,
        BrowserError::Execution { status, .. } => OperationFailure::Execution {
            status: match status {
                S::Canceled => ExecutionStatus::Canceled,
                S::Deadline => ExecutionStatus::Deadline,
                S::Deferred => ExecutionStatus::Deferred,
                S::Limited => ExecutionStatus::Limited,
                S::NeedsReconcile => ExecutionStatus::NeedsReconcile,
            },
        },
        BrowserError::Internal { .. } => OperationFailure::Internal,
        BrowserError::RecoveryCustodyMismatch { .. } => OperationFailure::RecoveryCustodyMismatch,
        BrowserError::WrongRoundtableFile { found_table } => {
            OperationFailure::WrongRoundtableFile {
                found_table: *found_table,
            }
        }
    }
}

/// The binding's refusal as `Category|detail`, for a host in the same worker
/// to raise as the binding's own failure type. The detail is the binding's
/// closed label or message, exactly what the native hosts receive.
#[must_use]
pub fn refusal_text(error: &BrowserError) -> String {
    use crate::wallet::BrowserExecutionStatus as S;
    match error {
        BrowserError::InvalidInput { details } => format!("InvalidInput|{details}"),
        BrowserError::Database { details } => format!("Database|{details}"),
        BrowserError::Protocol { details } => format!("Protocol|{details}"),
        BrowserError::UnsupportedProfile { profile, .. } => {
            format!("UnsupportedProfile|{profile}")
        }
        BrowserError::Signing { details } => format!("Signing|{details}"),
        BrowserError::Electrum { details } => format!("Electrum|{details}"),
        BrowserError::Execution { status, details } => {
            let status = match status {
                S::Canceled => "Canceled",
                S::Deadline => "Deadline",
                S::Deferred => "Deferred",
                S::Limited => "Limited",
                S::NeedsReconcile => "NeedsReconcile",
            };
            format!("Execution.{status}|{details}")
        }
        BrowserError::Internal { details } => format!("Internal|{details}"),
        BrowserError::RecoveryCustodyMismatch { details } => {
            format!("RecoveryCustodyMismatch|{details}")
        }
        BrowserError::WrongRoundtableFile { found_table: true } => {
            "WrongRoundtableFile.Table|".to_owned()
        }
        BrowserError::WrongRoundtableFile { found_table: false } => {
            "WrongRoundtableFile.Invitation|".to_owned()
        }
    }
}

/// The screen's form of the invitation diagnostics, as the native hosts map it.
fn invitation_diagnostics(
    value: BrowserTableInvitationDiagnostics,
) -> Result<screen::InvitationDiagnostics, BrowserError> {
    use roundtable::app::invitation::InvitationDecision as D;
    let signed = |value: u32| i32::try_from(value).map_err(|_| invalid("count out of range"));
    let time = |value: Option<u64>| -> Result<Option<Signed64>, BrowserError> {
        value
            .map(|seconds| {
                i64::try_from(seconds)
                    .map(Signed64::new)
                    .map_err(|_| invalid("time out of range"))
            })
            .transpose()
    };
    Ok(screen::InvitationDiagnostics {
        context_fingerprint: value.context_fingerprint,
        local_decision: match value.local_decision {
            D::Undecided => screen::InvitationDecision::Undecided,
            D::AcceptedPending | D::AcceptedInstalled => screen::InvitationDecision::Accepted,
            D::Rejected => screen::InvitationDecision::Rejected,
        },
        canceled: value.canceled,
        rejecting_seat: value.rejecting_seat.map(signed).transpose()?,
        certified: value.certified,
        member_present: value.member_present,
        relay_count: signed(value.relay_count)?,
        acknowledged_relay_count: signed(value.acknowledged_relay_count)?,
        notification_pending: value.notification_pending,
        retry_at: time(value.retry_at)?,
        cancellation_id: value.cancellation_id,
        delivery: value
            .delivery
            .map(|delivery| -> Result<screen::Delivery, BrowserError> {
                Ok(screen::Delivery {
                    phase: delivery.phase,
                    received: signed(delivery.received)?,
                    total: signed(delivery.total)?,
                    local_receipts: delivery
                        .local_receipts
                        .into_iter()
                        .map(|receipt| {
                            Ok(screen::Receipt {
                                // Seats are shown from one.
                                seat_number: signed(receipt.seat)?
                                    .checked_add(1)
                                    .ok_or_else(|| invalid("seat out of range"))?,
                                status: receipt.status,
                            })
                        })
                        .collect::<Result<_, BrowserError>>()?,
                })
            })
            .transpose()?,
        execution: screen::Execution {
            relay_active: value.relay_active,
            service_eligible: value.service_eligible,
            service_deadline_unix: time(value.service_deadline_unix)?,
            next_wake_unix: time(value.next_wake_unix)?,
            retry_available: value.retry_available,
        },
        table_name: value.table_name,
        threshold: Some(signed(value.threshold)?),
        participant_count: Some(signed(value.participant_count)?),
        initial_member_name: value.initial_member_name,
    })
}
