//! Native FROST boundary: common public recovery files and signing status.
use super::*;

pub(super) fn is_recovery(bytes: &[u8]) -> bool {
    app_files::is_frost_recovery(bytes)
}

pub(super) fn encode_recovery(archive: &[u8]) -> Result<Vec<u8>, BrowserError> {
    app_files::frame_frost(archive)
        .map_err(|_| invalid("FROST recovery file exceeds its size bound"))
}

pub(super) fn decode_recovery(bytes: &[u8]) -> Result<&[u8], BrowserError> {
    app_files::frost_payload(bytes)
        .map_err(|_| invalid("FROST recovery file is malformed or has an unsupported version"))
}

impl BrowserTableSession {
    /// Save the common public archive. Saving does not claim a verified backup.
    pub fn export_frost_recovery(&self, file_descriptor: i32) -> Result<(), BrowserError> {
        {
            let bytes = {
                let mut state = self.lock()?;
                if state.context.wallet_kind != BrowserTableWalletKind::Frost {
                    return Err(invalid("this session is not a FROST table"));
                }
                state.recovery_export_bytes()?
            };
            write_attachment(file_descriptor, &bytes)
        }
    }

    /// Read the user's saved file, fully validate it, and persist the backup gate.
    pub fn verify_frost_recovery(
        &self,
        file_descriptor: i32,
        now: u64,
    ) -> Result<BrowserTableSnapshot, BrowserError> {
        {
            let token = self.execution.capture()?;
            logged_formation_action(self, "formation.recovery_verify", || {
                let bytes = read_attachment(file_descriptor)?;
                let mut state = self.lock()?;
                let _command = token.begin()?;
                verify_captured(&mut state, &self.inner, &bytes, now)
            })
        }
    }
}

pub(super) fn verify_captured(
    state: &mut SessionState,
    inner: &Arc<Mutex<SessionState>>,
    bytes: &[u8],
    now: u64,
) -> Result<BrowserTableSnapshot, BrowserError> {
    if matches!(
        super::file_kind::classify_for_restore(&bytes),
        super::file_kind::RoundtableUserFileKind::Invitation
    ) {
        return Err(super::file_kind::wrong_file(false));
    }
    let archive = decode_recovery(&bytes)?;
    state
        .member
        .verify_frost_recovery(archive, now)
        .map_err(|error| core_error(error))?;
    state.execution_now = now;
    state.revision = state.revision.saturating_add(1);
    state.ensure_wallet(inner)?;
    state.snapshot()
}

impl SessionState {
    pub(super) fn frost_status_projection(
        &self,
        txid: &Txid,
    ) -> Result<Option<BrowserTableFrostStatus>, BrowserError> {
        {
            if self.member.frost_policy().is_none() {
                return Ok(None);
            }
            self.member.frost_status(txid).map_err(core_error).map(|s| {
                Some(BrowserTableFrostStatus {
                    state: s.state.to_owned(),
                    approved: s.approved,
                    prepared: s.prepared,
                    signature_saved: s.signature_saved,
                    signature_queued: s.signature_queued,
                    signature_accepted: s.signature_accepted,
                    commitments_received: s.commitments_received as u32,
                    signatures_received: s.signatures_received as u32,
                })
            })
        }
    }
}

/// Restoring the common archive creates a fresh local execution history while
/// preserving the original setup identity and all three personal key bindings.

pub(super) fn validate_restore(
    custody: &Custody,
    wrapped: &[u8],
) -> Result<restore::ValidatedArchive, BrowserError> {
    // A portable file never imports an old nonce/approval history. Once a
    // validated context is saved, interrupted restores resume through `open`.
    let raw = decode_recovery(wrapped)?;
    let archive = Wire::decode(raw).map_err(core_error)?;
    let intent = archive.archive_intent().map_err(core_error)?;
    if !supports_session_quorum(
        BrowserTableWalletKind::Frost,
        usize::from(intent.members),
        u16::from(intent.threshold),
    ) {
        return Err(invalid(
            "FROST archive is outside the supported mobile profile",
        ));
    }
    let chain = intent.chain.clone();
    let network = roundtable::Network::from_negotiation_chain(&chain)
        .ok_or_else(|| invalid("unsupported Bitcoin network"))?;
    let mobile = mobile_network(network)?;
    let host = seeded_custody::frost_host(&custody.bytes, &chain, intent.wallet)?;
    let account = custody.account(mobile)?;
    let seat = Participant::frost_restore_seat(raw, &custody.seal(), &chain, &host)
        .map_err(core_error)?
        .ok_or_else(|| BrowserError::RecoveryCustodyMismatch {
            details: "the supplied identity is absent from the verified archive".into(),
        })?;
    // Persist the validated reopening recipe before claiming the shared wallet
    // registry or opening BDK. A later interruption can then resume through
    // `open` instead of leaving an activated registry entry with no context.
    let context = SessionContext {
        identity: Identity {
            session_id: intent.id(),
            wallet_id: intent.wallet,
            network,
            members: intent.members as usize,
            threshold: u16::from(intent.threshold),
            my_slot: seat,
            table_created: 1,
        },
        relay_sets: RelaySets::new(
            intent.formation_routes.clone(),
            intent.wallet_routes.clone(),
        )
        .map_err(core_error)?,
        invitation: None,
        name: intent.name.clone(),
        initial_member_name: None,
        wallet_kind: BrowserTableWalletKind::Frost,
    };
    let raw = raw.to_vec();
    let seal = custody.seal();
    Ok(restore::ValidatedArchive {
        context,
        participant: Box::new(move |layout, now| {
            Participant::restore_frost(layout, &raw, seal, account, chain, host, now)
                .map_err(core_error)
        }),
    })
}

pub(super) fn formation_progress(
    review: &roundtable::table::negotiation::FrostFormationReview,
    activated: bool,
) -> BrowserTableFrostFormationProgress {
    use roundtable::table::negotiation::FrostFormationStage as Core;
    use BrowserTableFrostFormationStage as Ui;
    BrowserTableFrostFormationProgress {
        retirement_blocked: review.retirement_blocked,
        setup_fingerprint: review.setup_digest.map(|id| hex(&id)),
        parameters_fingerprint: review.params_hash.map(|id| hex(&id)),
        stage: match review.stage {
            Core::CollectingMembers => Ui::WaitingMembers,
            Core::AgreeingSetup => Ui::AgreeingSetup,
            Core::GeneratingShares => Ui::KeyContributions,
            Core::CertifyingShares => Ui::KeyConfirmations,
            Core::RetainingRecovery => Ui::VerifyingRecovery,
            Core::ReviewingPolicy if review.final_approvals > 0 => Ui::FinalAgreement,
            Core::ReviewingPolicy => Ui::ReviewWallet,
            Core::SavingRecovery => Ui::RecoveryRequired,
            Core::Ready if activated => Ui::Ready,
            Core::Ready => Ui::RecoveryRequired,
            Core::Conflict | Core::Rejected => Ui::Stopped,
        },
        setup_agreed: review.setup_approvals == review.members,
        key_contributions: Some(u32::from(review.round1)),
        key_confirmations: Some(u32::from(review.round2)),
        recovery_verified: review.recovery_verified,
        recovery_acknowledgments: Some(u32::from(review.recovery_acks)),
        backup_state: if review.backup_verified {
            BrowserTableFrostBackupState::Verified
        } else {
            BrowserTableFrostBackupState::Required
        },
        activated,
    }
}
