//! Saved bounded diagnostics use the same retained controller as other local
//! recovery. No Member inspection or command execution is needed here.
use super::*;
type Failure = Option<AppCommandFailure>;
type Read = command_store::jobs::Job<Option<storage::Snapshot>>;
pub(super) struct Lookup {
    flow: shared::Recovery<(), Read, Failure, BrowserError>,
    pub(super) source: Arc<Source>,
    id: String,
}
impl Lookup {
    fn new(session: &BrowserTableSession, id: String) -> Result<Self, BrowserError> {
        valid_id(&id)?;
        let source = Source::new(session)?;
        let flow =
            shared::Recovery::new(source.token.portable_owner()?, source.portable_deadline, ());
        Ok(Self { flow, source, id })
    }
    pub(super) fn poll(
        &mut self,
        session: &BrowserTableSession,
    ) -> Poll<Result<Failure, BrowserError>> {
        self.flow.poll(&mut Adapter {
            session,
            source: &self.source,
            id: &self.id,
        })
    }
}
struct Adapter<'a> {
    session: &'a BrowserTableSession,
    source: &'a Arc<Source>,
    id: &'a str,
}
impl shared::Host for Adapter<'_> {
    type Work = ();
    type Task = Read;
    type Output = Failure;
    type Value = Failure;
    type Error = BrowserError;
    fn current(&mut self) -> Result<shared::Current, BrowserError> {
        self.source.matches(self.session)?;
        self.source.sample()
    }
    fn refusal(reason: shared::Refusal) -> BrowserError {
        refusal(reason)
    }
    fn terminal(error: BrowserError) -> BrowserError {
        terminal(error)
    }
    fn stop(&mut self) {
        self.source.stop();
    }
    fn dispatch(&mut self, (): ()) -> Result<shared::Dispatch<(), Read>, BrowserError> {
        Ok(shared::Dispatch::Started(storage::read_until_checked(
            self.session,
            self.id.into(),
            self.source.deadline,
            {
                let source = self.source.clone();
                move || source.current()
            },
        )?))
    }
    fn poll_task(
        &mut self,
        task: &mut Read,
        stopping: bool,
    ) -> Poll<Result<shared::Next<(), Failure>, BrowserError>> {
        if stopping {
            task.stop();
        }
        task.poll().map(|result| {
            result.map(|snapshot| {
                shared::Next::Output(snapshot.and_then(|snapshot| snapshot.saved.failure))
            })
        })
    }
    fn can_deliver(&mut self, _: &Failure) -> Poll<Result<(), BrowserError>> {
        Poll::Ready(Ok(()))
    }
    fn finish(output: Failure) -> Failure {
        output
    }
}
#[derive(Default)]
pub(in crate::wallet::session) struct Controller {
    active: Option<Lookup>,
    retained: std::sync::Weak<()>,
}
impl Controller {
    pub(super) fn take_owned(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Lookup, BrowserError> {
        valid_id(&id)?;
        if self.retained.upgrade().is_some() || self.active.as_ref().is_some_and(|job| job.id != id)
        {
            return Err(busy());
        }
        // If compatibility polling already started this exact query, move that
        // original job, retaining its owner, clock, deadline and in-flight work.
        let job = match self.active.take() {
            Some(job) => job,
            None => Lookup::new(session, id)?,
        };
        let slot = Arc::new(());
        job.source
            .query_slot
            .set(slot.clone())
            .map_err(|_| stopped())?;
        self.retained = Arc::downgrade(&slot);
        Ok(job)
    }

    pub(in crate::wallet::session) fn failure(
        &mut self,
        session: &BrowserTableSession,
        id: String,
    ) -> Result<Failure, BrowserError> {
        if self.retained.upgrade().is_some() {
            return Err(busy());
        }
        if let Some(job) = &mut self.active {
            let same = job.id == id;
            match job.poll(session) {
                Poll::Pending => return Err(busy()),
                Poll::Ready(result) => {
                    self.active = None;
                    if same {
                        return result;
                    }
                }
            }
        }
        self.active = Some(Lookup::new(session, id)?);
        match self.active.as_mut().expect("inserted lookup").poll(session) {
            Poll::Pending => Err(busy()),
            Poll::Ready(result) => {
                self.active = None;
                result
            }
        }
    }
}
