//! Retained public manifest checking. No partial result is a Checked value.
use super::*;
use std::task::Poll;

pub(crate) struct ManifestCheck(Option<Work>);
struct Work {
    context: Context,
    manifest: Manifest,
    author: u8,
    phase: Phase,
    group: usize,
    input: usize,
    sessions: BTreeMap<(u32, u8), Session>,
    used: BTreeSet<(u8, [u8; 66])>,
    first_component_error: Option<Error>,
}
enum Phase {
    Admission,
    Offers {
        scopes: Vec<crate::motion::nonce_window::Scope>,
        next: usize,
    },
    Components,
    Identity,
}

#[derive(Clone, Copy)]
pub(super) enum ComponentBoundary {
    BeforeNonces,
    NoncesRead,
    SessionBuilt,
    PartialVerified,
}

impl ManifestCheck {
    pub(super) fn new(context: Context, manifest: Manifest, author: u8) -> Self {
        Self(Some(Work {
            context,
            manifest,
            author,
            phase: Phase::Admission,
            group: 0,
            input: 0,
            sessions: BTreeMap::new(),
            used: BTreeSet::new(),
            first_component_error: None,
        }))
    }

    /// Layout, each offer, each group/input and final encoding have separate
    /// turns. Actual nonce aliasing is checked on that group/input;
    /// callers must measure these too, rather than calling this real-time.
    /// Error, completion or drop permanently ends this particular work owner.
    pub(crate) fn step(&mut self) -> Result<Poll<Checked>, Error> {
        self.step_with_component_boundaries(|_| {})
    }

    // The timing fixture samples the same component invocation. Normal callers
    // supply an empty callback and acquire no timer or diagnostic state.
    pub(super) fn step_with_component_boundaries(
        &mut self,
        mut boundary: impl FnMut(ComponentBoundary),
    ) -> Result<Poll<Checked>, Error> {
        let mut work = self.0.take().ok_or(Error::Binding)?;
        match &mut work.phase {
            Phase::Admission => {
                work.context.proposal_matches(&work.manifest.proposal)?;
                let (_, scopes) = work
                    .manifest
                    .offer_layout(&work.context.profile, work.author)
                    .map_err(|_| Error::Proof)?;
                work.phase = if scopes.is_empty() {
                    Phase::Components
                } else {
                    Phase::Offers { scopes, next: 0 }
                };
            }
            Phase::Offers { scopes, next } => {
                work.manifest.offers[*next]
                    .verify_for_profile(&work.context.profile, &scopes[*next])
                    .map_err(|_| Error::Proof)?;
                *next += 1;
                if *next == scopes.len() {
                    work.phase = Phase::Components;
                }
            }
            Phase::Components => {
                let group = &work.manifest.groups[work.group];
                let input = &group.inputs[work.input];
                let ordinal = work.input as u8; // admitted layout has at most 32 inputs
                boundary(ComponentBoundary::BeforeNonces);
                let nonces = work
                    .manifest
                    .unique_nonce_map(
                        group.mask,
                        ordinal,
                        work.context.profile.proposer,
                        &mut work.used,
                    )
                    .map_err(|_| Error::Proof)?;
                boundary(ComponentBoundary::NoncesRead);
                // The original verifier reports an invalid/aliased nonce
                // anywhere before any partial-signature error. Preserve that
                // ordering without a second traversal of every nonce map.
                if work.first_component_error.is_none() {
                    let verified =
                        work.context
                            .session(group.mask, ordinal, &nonces)
                            .and_then(|session| {
                                boundary(ComponentBoundary::SessionBuilt);
                                session.verify(
                                    work.context.profile.proposer,
                                    input.proposer_partial,
                                )?;
                                boundary(ComponentBoundary::PartialVerified);
                                Ok(session)
                            });
                    match verified {
                        Ok(session) => {
                            work.sessions.insert((group.mask, ordinal), session);
                        }
                        Err(error) => work.first_component_error = Some(error),
                    }
                }
                work.input += 1;
                if work.input == group.inputs.len() {
                    work.input = 0;
                    work.group += 1;
                    if work.group == work.manifest.groups.len() {
                        if let Some(error) = work.first_component_error {
                            return Err(error);
                        }
                        work.phase = Phase::Identity;
                    }
                }
            }
            Phase::Identity => {
                let (manifest_bytes, id) = work
                    .manifest
                    .encode_with_id()
                    .map_err(|_| Error::Encoding)?;
                return Ok(Poll::Ready(Checked {
                    manifest: work.manifest,
                    manifest_bytes,
                    profile: work.context.profile,
                    facts: work.context.facts,
                    payment_facts: work.context.payment_facts,
                    baseline: work.context.baseline,
                    canonical: work.context.canonical,
                    id,
                    sessions: work.sessions,
                    observed_approvals: Default::default(),
                }));
            }
        }
        self.0 = Some(work);
        Ok(Poll::Pending)
    }

    /// Compatibility for existing synchronous callers. This loop does not
    /// qualify native cooperative scheduling; hosts must retain and step work.
    pub(super) fn finish(mut self) -> Result<Checked, Error> {
        loop {
            if let Poll::Ready(value) = self.step()? {
                return Ok(value);
            }
        }
    }
}
