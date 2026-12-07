/*
 * Adapted from Padawan Wallet concepts under the Apache License 2.0.
 * See THIRD_PARTY_LICENSES.md for source attribution.
 */
package org.roundtable

/**
 * Debug-only deterministic snapshots for visual review and screenshot capture.
 *
 * The browser fixture renderer uses these snapshots without opening a wallet.
 */
object RoundtablePreviewFixtures {

    val recoverySetupNames = listOf("recovery_setup_frost_phrase", "recovery_setup_frost_words", "recovery_setup_frost_file", "recovery_setup_frost_saving", "recovery_setup_frost_verifying", "recovery_setup_frost_failed", "recovery_setup_frost_activating", "recovery_setup_frost_ready", "recovery_setup_musig_phrase", "recovery_setup_musig_file", "recovery_setup_script_phrase")

    val musig2Names = listOf("musig2_review", "musig2_preparing", "musig2_signatures", "musig2_unlock", "musig2_resources", "musig2_completion_recovery", "musig2_complete")

    /** Every fixture name [snapshot] handles explicitly ("welcome" is the plain default). */
    val names: List<String> = listOf(
        "saved_opening", "saved_opening_paused", "saved_opening_backup_unavailable",
        "musig2_wallet", "musig2_wallet_preparing", "musig2_browse",
        "musig2_invitation", "musig2_members", "musig2_recovery",
        "create_frost", "create_frost_2of2", "invitation_frost_2of2", "formation_frost", "frost_proposals", "frost_review", "frost_recovery",
        "musig_setup_members", "musig_setup_preparing", "musig_setup_review", "musig_setup_founder_review", "musig_setup_approved", "musig_setup_handoff", "p2wsh_setup_members", "p2wsh_setup_preparing", "p2wsh_setup_review", "p2wsh_setup_founder_review", "p2wsh_setup_approved", "p2wsh_setup_handoff",
        "frost_setup_members", "frost_setup_creator", "frost_setup_joiner", "frost_setup_retaining", "frost_setup_verifying", "frost_setup_review", "frost_setup_approved", "frost_setup_finalizing", "frost_setup_stopped",
        "frost_setup_member_details", "musig_setup_member_details", "p2wsh_setup_member_details",
        "create_musig2_2", "create_musig2_3", "create_musig2_5",
        "create_type_picker",
        "welcome",
        "restore_ready",
        "tables",
        "tables_wallet",
        "tables_send",
        "tables_send_beta",
        "tables_create",
        "tables_unavailable",
        "tables_quiet",
        "tables_closed",
        "create",
        "join",
        "join_scan",
        "join_error",
        "create_required_name",
        "create_unnamed_reminder",
        "create_2of3",
        "create_3of5",
        "invitation_redesign", "invitation_redesign_pending", "invitation_redesign_members",
        "invitation_redesign_wallet", "invitation_3of5",
        "members_3of5",
        "welcome_canceled",
        "runtime_error",
        "unavailable",
        "unavailable_legacy",
        "invitation_review",
        "invitation_review_scanned",
        "invitation_review_checking",
        "invitation_review_incomplete",
        "invitation_review_paused",
        "invitation_review_failed",
        "invitation_review_offline",
        "invitation_review_saving",
        "invitation_review_closed",
        "invitation_review_accepted",
        "invitation_review_existing_wallet",
        "formation",
        "founder_qr",
        "resume_table",
        "joining",
        "formation_sending",
        "formation_reconnecting",
        "formation_confirming",
        "formation_review", "founder_review",
        "formation_handoff",
        "formation_failure", "formation_conflicting_draft",
        "canceled_local",
        "canceled_remote",
        "canceled_creator",
        "canceled_joined",
        "canceled_observer",
        "canceled_partial",
        "canceled_delivered",
        "canceled_paused",
        "canceled_unrelated_wallet",
        "canceled_finalizing",
        "canceled_stopped",
        "canceled_authority_unavailable",
        "wallet",
        "activity",
        "activity_pending",
        "activity_sent",
        "send",
        "receive",
        "send_error",
        "receive_unavailable",
        "wallet_empty",
        "wallet_offline",
        "wallet_unchecked",
        "payment_error",
        "payments_empty",
        "payments",
        "review",
        "payment_waiting",
        "payment_broadcast",
        "payment_confirmed",
        "payment_failed",
        "payment_unverified",
        "details",
        "proposals_many", "proposals_browse", "proposal_overlap", "proposal_declined",
        "proposal_closed_notice", "proposal_resume", "proposal_draft", "proposal_decline_pending",
    ) + musig2Names + recoverySetupNames + RoundtableTallyFixtures.names

    /** The command-error row shown with the fixture, if any. */
    fun message(name: String): String? = when (name) {
        // Exactly what `RoundtableViewModel.invitationReadFailed()` sets, so the fixture frames
        // the real failure the join screen has to show.
        "join_error" -> "The invitation could not be read"
        "payment_error" -> "Amount exceeds available balance"
        else -> null
    }

    /** Child navigation and raw draft are the same shared state used by both application roots. */
    fun walletUiState(name: String): RoundtableWalletUiState {
        val page = when {
            name in RoundtableTallyFixtures.names && !name.endsWith("_wallet") -> RoundtableWalletPage.REVIEW
            else -> when (name) {
                in musig2Names -> RoundtableWalletPage.REVIEW
                "send", "send_error", "tables_send", "tables_send_beta" -> RoundtableWalletPage.SEND
                "receive", "receive_unavailable" -> RoundtableWalletPage.RECEIVE
                "review", "payment_waiting", "payment_broadcast", "payment_confirmed", "payment_failed", "payment_unverified", "proposal_overlap", "proposal_declined", "proposal_resume", "proposal_draft", "frost_review" -> RoundtableWalletPage.REVIEW
                "activity", "activity_pending", "activity_sent" -> RoundtableWalletPage.ACTIVITY
                else -> RoundtableWalletPage.NONE
            }
        }
        return RoundtableWalletUiState(
            walletId = if (name == "tables_send_beta") "d".repeat(64) else walletSnapshot(WalletTab.WALLET).identity.walletId,
            page = page,
            reviewId = REVIEW_MOTION_ID.takeIf { page == RoundtableWalletPage.REVIEW },
            activityId = when (name) {
                "activity", "activity_sent" -> CONFIRMED_MOTION_ID
                "activity_pending" -> "e".repeat(64)
                else -> null
            },
            browseProposals = name == "proposals_browse" || name == "musig2_browse",
            proposalRows = when (name) {
                "proposals_browse" -> proposalFixtureRows(32)
                "musig2_browse" -> musig2Snapshot("musig2_review").motions
                else -> emptyList()
            },
            nextProposalCursor = "fixture-next".takeIf { name == "proposals_browse" },
            proposalQueryRevision = 1,
            sendDraft = RoundtableSendDraft(recipient = RECEIVE_ADDRESS,
                amount = if (name == "tables_send_beta") "12000" else "25000", feeRate = "2"),
            sendError = if (name == "send_error") "The payment could not be prepared" else null,
        )
    }

    /** Whether the fixture renders the resume-mode Welcome overlay over its snapshot. */
    fun showWelcome(name: String): Boolean = name == "resume_table"
    fun showCreate(name: String): Boolean = name == "create" || name.startsWith("create_") || name == "tables_create"

    /**
     * The join screen. The prefix is `join_`, not `join`: `joining` is a screen of its own
     * (the formation wait), and `startsWith("join")` would render it as this one.
     */
    fun showJoin(name: String): Boolean = name == "join" || name.startsWith("join_")

    /** QR fixture metadata contains no invitation bytes, transfer identifiers or module matrices. */
    fun hostCapabilities(name: String): RoundtableHostCapabilities = RoundtableHostCapabilities(
        canDisplayInvitationQr = name == "founder_qr",
        canScanInvitationQr = name == "join_scan",
        canCreateFrost = name == "create_frost" || name == "create_frost_2of2",
    )

    fun invitationSource(name: String): RoundtableInvitationSource = when (name) {
        "invitation_review_scanned" -> RoundtableInvitationSource.QR
        "invitation_review", "invitation_review_checking", "invitation_review_offline",
        "invitation_review_incomplete", "invitation_review_paused", "invitation_review_failed",
        "invitation_review_saving", "invitation_review_closed", "invitation_review_accepted",
        "invitation_review_existing_wallet", "invitation_3of5", "invitation_frost_2of2" -> RoundtableInvitationSource.FILE
        else -> RoundtableInvitationSource.UNKNOWN
    }

    fun invitationScannerUiState(name: String): RoundtableInvitationScannerUiState? =
        if (name == "join_scan") {
            RoundtableInvitationScannerUiState(
                phase = RoundtableInvitationScannerPhase.COLLECTING,
                framesCollected = 2,
                frameCount = 4,
            )
        } else null

    fun invitationQrUiState(name: String): RoundtableInvitationQrUiState? =
        if (name == "founder_qr") {
            RoundtableInvitationQrUiState(
                seatNumber = 3,
                phase = RoundtableInvitationQrPhase.READY,
                frameIndex = 1,
                frameCount = 4,
                locallyMarkedShared = true,
            )
        } else null

    /**
     * The restore screen with both steps done: a table file chosen and twelve words typed (the
     * public BIP-39 test words, never a wallet's). Over the plain welcome snapshot.
     */
    fun restoreDraft(name: String): RoundtableRestoreDraft? = if (name == "restore_ready") RoundtableRestoreDraft(
        fileName = "Kitchen fund.table",
        fileMeta = "4 KB",
        words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    ) else null

    fun recoveryKit(name: String): RoundtableRecoveryKit? = when (name) {
        in recoverySetupNames -> {
            val frost = name.contains("_frost_")
            val musig = name.contains("_musig_")
            val phase = name.substringAfterLast('_')

            RoundtableRecoveryKit(tableId = "recovery", tableName = if (frost) "Studio co-op" else TABLE_NAME,
                fileName = if (frost) "studio-co-op.table" else "ski-trip-fund.table",
                threshold = if (musig) 3 else 2, participantCount = 3,
                words = List(11) { "abandon" } + "about",
                revealed = phase == "words", wordsConfirmed = phase !in listOf("phrase", "words"),
                saving = phase in listOf("saving", "verifying"), fileSaved = phase in listOf("ready", "activating"),
                walletType = if (frost) RoundtableWalletType.FROST else if (musig) RoundtableWalletType.MUSIG2 else RoundtableWalletType.SCRIPT_MULTISIG,
                frostBackupState = when (phase) {
                    "saving" -> RoundtableFrostBackupState.EXPORTING
                    "verifying" -> RoundtableFrostBackupState.VERIFYING
                    "failed" -> RoundtableFrostBackupState.FAILED
                    "ready", "activating" -> RoundtableFrostBackupState.VERIFIED
                    else -> RoundtableFrostBackupState.REQUIRED
                }, frostActivated = phase == "ready")
        }
        "frost_recovery" -> RoundtableRecoveryKit(
            tableName = "Studio co-op", fileName = "studio-co-op.table", threshold = 2, participantCount = 3,
             wordsConfirmed = true, walletType = RoundtableWalletType.FROST,
            frostBackupState = RoundtableFrostBackupState.REQUIRED,
        )
        "musig2_recovery" -> RoundtableRecoveryKit(
            tableName = TABLE_NAME, fileName = "ski-trip-fund.table", threshold = 3, participantCount = 3,
             wordsConfirmed = true, walletType = RoundtableWalletType.MUSIG2,
        )
        else -> null
    }

    fun createForm(name: String): RoundtableCreateForm = when (name) {
        "create_musig2_2", "create_musig2_3", "create_musig2_5" -> RoundtableCreateForm(RoundtableTableDraft(
            TABLE_NAME,
            when (name) {
                "create_musig2_2" -> RoundtableQuorum.TWO_OF_TWO
                "create_musig2_5" -> RoundtableQuorum.FIVE_OF_FIVE
                else -> RoundtableQuorum.THREE_OF_THREE
            }, "Marta", walletType = RoundtableWalletType.MUSIG2))
        "create_frost" -> RoundtableCreateForm(RoundtableTableDraft("Studio co-op", RoundtableQuorum.TWO_OF_THREE, "Marta", walletType = RoundtableWalletType.FROST))
        "create_frost_2of2" -> RoundtableCreateForm(RoundtableTableDraft("Studio co-op", RoundtableQuorum.TWO_OF_TWO, "Marta", walletType = RoundtableWalletType.FROST))
        "create_required_name" -> RoundtableCreateForm(attempted = true)
        "create_unnamed_reminder" -> RoundtableCreateForm(RoundtableTableDraft(TABLE_NAME), attempted = true)
        // "create" opens on 2 of 2, the rule a new table starts on; this is the middle one.
        "create_2of3" -> RoundtableCreateForm(RoundtableTableDraft(TABLE_NAME, RoundtableQuorum.TWO_OF_THREE, "Marta"))
        "create_3of5" -> RoundtableCreateForm(RoundtableTableDraft(TABLE_NAME, RoundtableQuorum.THREE_OF_FIVE, "Marta"))
        else -> RoundtableCreateForm()
    }

    fun workspaceUiState(name: String, network: String): RoundtableWorkspaceUiState {
        if (name in setOf("saved_opening", "saved_opening_paused", "saved_opening_backup_unavailable")) return RoundtableWorkspaceUiState(
            tables = listOf(RoundtableTableSummary("saved", snapshot(name, network))),
            selectedTableId = "saved", supportsMultipleTables = true)

        if (name.startsWith("invitation_redesign_")) return RoundtableWorkspaceUiState(
            tables = listOf(RoundtableTableSummary("invited", snapshot(name, network))),
            selectedTableId = "invited", supportsMultipleTables = true)
        if (name.startsWith("invitation_") || name == "musig2_invitation") return RoundtableWorkspaceUiState(supportsMultipleTables = true)
        if (name in recoverySetupNames) return RoundtableWorkspaceUiState(
            tables = listOf(RoundtableTableSummary("recovery", snapshot(name, network))),
            selectedTableId = "recovery", supportsMultipleTables = true)
        if (name.startsWith("frost_setup_") || name.startsWith("musig_setup_") || name.startsWith("p2wsh_setup_")) return RoundtableWorkspaceUiState(
            tables = listOf(RoundtableTableSummary("frost-setup", snapshot(name, network))),
            selectedTableId = "frost-setup", supportsMultipleTables = true)
        if (!name.startsWith("tables")) return RoundtableWorkspaceUiState()
        val wallet = walletSnapshot(WalletTab.WALLET).let {
            if (name == "tables_quiet") it.copy(motions = emptyList()) else it
        }
        val other = secondTableWallet(wallet)
        val formed = listOf(RoundtableTableSummary("alpha", wallet), RoundtableTableSummary("beta", other))
        val tables = formed + listOf(
            RoundtableTableSummary("forming", snapshot("formation", network)),
            RoundtableTableSummary("closed", snapshot(if (name == "tables_closed") "canceled_stopped" else "canceled_creator", network), occupied = false),
            RoundtableTableSummary("unavailable", snapshot("unavailable", network)))
        val selected = when (name) {
            "tables_unavailable" -> "unavailable"
            "tables_closed" -> "closed"
            "tables_send_beta" -> "beta"
            else -> "alpha"
        }
        return RoundtableWorkspaceUiState(tables, selected,
            showTables = name == "tables" || name == "tables_quiet", supportsMultipleTables = true)
    }

    private fun secondTableWallet(wallet: RoundtableSnapshot.Wallet) = wallet.copy(
        tableName = "Family fund", confirmedBalanceSats = 82_400,
        identity = wallet.identity.copy(walletId = "d".repeat(64)), threshold = 3, participantCount = 5,
        memberSeats = previewMembers(5),
        motions = wallet.motions.map { it.copy(status = it.status.copy(signaturesRequired = 3)) },
    )

    /** The snapshot for [name]; unknown names fall back to the plain Welcome. */
    fun snapshot(name: String, network: String): RoundtableSnapshot = when (name) {
        "saved_opening", "saved_opening_paused", "saved_opening_backup_unavailable" -> RoundtableSnapshot.Opening(
            waiting = name == "saved_opening", tableName = "Studio co-op", threshold = 2, participantCount = 3,
            recoveryStatusUnreadable = name == "saved_opening_backup_unavailable")

        in RoundtableTallyFixtures.names -> RoundtableTallyFixtures.snapshot(name, network)
        "frost_setup_member_details", "musig_setup_member_details", "p2wsh_setup_member_details" ->
            snapshot(name.replace("_member_details", "_review"), network)
        in recoverySetupNames -> {
            val kit = requireNotNull(recoveryKit(name))
            walletSnapshot(WalletTab.WALLET).copy(tableName = kit.tableName, walletType = kit.walletType, threshold = kit.threshold)
        }
        "musig2_wallet", "musig2_browse", "musig2_recovery" -> musig2Snapshot("musig2_review")
        "musig2_members" -> musig2Snapshot("musig2_review").copy(selectedTab = WalletTab.TABLE, selectedMotion = null)
        "musig2_invitation" -> invitationReviewSnapshot(network).let {
            it.copy(facts = it.facts.copy(walletType = RoundtableWalletType.MUSIG2, threshold = 3))
        }
        "invitation_frost_2of2" -> invitationReviewSnapshot(network).let {
            it.copy(facts = it.facts.copy(walletType = RoundtableWalletType.FROST, threshold = 2, participantCount = 2, seatNumber = 2))
        }
        "musig2_wallet_preparing" -> musig2Snapshot("musig2_preparing")
        in musig2Names -> musig2Snapshot(name)

        "tables", "tables_wallet", "tables_send", "tables_create" -> walletSnapshot(WalletTab.WALLET)
        "tables_quiet" -> walletSnapshot(WalletTab.WALLET).copy(motions = emptyList())
        "tables_send_beta" -> secondTableWallet(walletSnapshot(WalletTab.WALLET))
        "tables_closed" -> snapshot("canceled_stopped", network)
        "tables_unavailable" -> RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE)
        "invitation_redesign" -> invitationReviewSnapshot(network).let { invitation ->
            invitation.copy(runtimeNotice = "", facts = invitation.facts.copy(
                tableName = "Studio co-op", threshold = 3, participantCount = 5,
                seatNumber = 3, walletType = RoundtableWalletType.FROST, initialMemberName = null))
        }
        "invitation_redesign_pending" -> RoundtableSnapshot.SetupPending(RoundtableSetupContext(
            "invited", INVITATION_FINGERPRINT, network, "Studio co-op", 3, 5, 3,
            RoundtableWalletType.FROST, "preview-decision"))
        "invitation_redesign_members" -> RoundtableSnapshot.Joining(
            "", "", walletType = RoundtableWalletType.FROST, threshold = 3, tableName = "Studio co-op", mySeatNumber = 3,
            memberSeats = previewMembers(5).map { seat -> seat.copy(claimed = seat.seatNumber <= 3,
                name = seat.name.takeIf { seat.seatNumber < 3 }) },
            progress = previewFormation().copy(claimedSeats = 3, participantCount = 5))
        "invitation_redesign_wallet" -> (snapshot("activity_sent", network) as RoundtableSnapshot.Wallet).copy(
            runtimeNotice = "", tableName = "Studio co-op", walletType = RoundtableWalletType.FROST,
            threshold = 3, participantCount = 5, memberSeats = previewMembers(5))
        "invitation_3of5" -> invitationReviewSnapshot(network).let { it.copy(facts = it.facts.copy(threshold = 3, participantCount = 5, seatNumber = 5)) }
        "members_3of5" -> walletSnapshot(WalletTab.TABLE).copy(threshold = 3, participantCount = 5, mySeatNumber = 5,
            memberSeats = previewMembers(5), formationProgress = null)
        "unavailable" -> RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.SAVED_TABLE_UNAVAILABLE)
        "unavailable_legacy" -> RoundtableSnapshot.Unavailable(RoundtableUnavailableReason.LEGACY_SAVED_TABLE, retryAvailable = false)
        "wallet_empty" -> walletSnapshot(WalletTab.WALLET, motions = emptyList()).copy(
            confirmedBalanceSats = 0, pendingBalanceSats = 0, transactions = emptyList())
        "wallet_offline" -> walletSnapshot(WalletTab.WALLET).copy(
            backendHealth = RoundtableBackendHealth.UNAVAILABLE, walletUpdatesUnavailable = true)
        // The default before any backend round-trip: the wide footer must not claim the server
        // is reachable, and must not pulse a live connection, on an unobserved backend.
        "wallet_unchecked" -> walletSnapshot(WalletTab.WALLET).copy(
            backendHealth = RoundtableBackendHealth.UNKNOWN)
        "send", "send_error", "receive", "payment_error" -> walletSnapshot(WalletTab.WALLET)
        "receive_unavailable" -> walletSnapshot(WalletTab.WALLET).copy(
            backendHealth = RoundtableBackendHealth.UNAVAILABLE, walletUpdatesUnavailable = true)
        "payment_waiting", "payment_broadcast", "payment_confirmed", "payment_failed", "payment_unverified" -> {
            val phase = when (name) {
                "payment_waiting" -> RoundtableMotionPhase.WAITING_FOR_OTHERS
                "payment_broadcast" -> RoundtableMotionPhase.BROADCAST
                "payment_confirmed" -> RoundtableMotionPhase.CONFIRMED
                "payment_failed" -> RoundtableMotionPhase.CANNOT_COMPLETE
                else -> RoundtableMotionPhase.UNKNOWN
            }
            val complete = phase == RoundtableMotionPhase.BROADCAST || phase == RoundtableMotionPhase.CONFIRMED
            val motion = reviewMotion.copy(
                status = reviewMotion.status.copy(phase = phase, signedByThisDevice = true,
                    signaturesCollected = if (complete) 2 else 1,
                    transactionId = if (complete) REVIEW_MOTION_ID else null,
                    confirmations = if (phase == RoundtableMotionPhase.CONFIRMED) 6 else 0,
                    failure = if (phase == RoundtableMotionPhase.CANNOT_COMPLETE) RoundtableMotionFailure.INPUT_ALREADY_SPENT else null),
                canApproveAndSign = false, paymentDetailsAvailable = name != "payment_unverified")
            walletSnapshot(WalletTab.WALLET, listOf(motion), RoundtableMotionDetail(motion, null))
        }
        "musig_setup_members", "musig_setup_preparing", "musig_setup_review", "musig_setup_founder_review", "musig_setup_approved", "musig_setup_handoff", "p2wsh_setup_members", "p2wsh_setup_preparing", "p2wsh_setup_review", "p2wsh_setup_founder_review", "p2wsh_setup_approved", "p2wsh_setup_handoff" -> {
            val type = if (name.startsWith("musig_")) RoundtableWalletType.MUSIG2 else RoundtableWalletType.SCRIPT_MULTISIG
            val threshold = if (type == RoundtableWalletType.MUSIG2) 3 else 2
            val stage = name.substringAfter("_setup_")
            val initial = snapshot("formation", network) as RoundtableSnapshot.CreatorFormation
            val members = bitcoinReviewMembers(previewMembers().map { it.copy(claimed = stage != "members" || it.seatNumber != 3,
                publisherPublic = (it.seatNumber + 5).toString(16).repeat(64)) }, type,
                if (stage in listOf("members", "preparing")) null else "b8".repeat(32))
            val approved = stage in listOf("approved", "handoff")
            val progress = previewFormation().copy(
                stage = if (stage == "handoff") RoundtableFormationStage.CERTIFIED_HANDOFF else RoundtableFormationStage.WAITING_PARTICIPANTS,
                claimedSeats = if (stage == "members") 2 else 3, completeRoster = stage != "members",
                candidateId = if (stage in listOf("members", "preparing")) null else "b8".repeat(32),
                canApprove = stage.endsWith("review"), ownApprovalSaved = approved, canReject = !approved,
                approvals = if (stage == "handoff") 3 else if (approved) 2 else 0,
                policySummary = "$threshold of 3 signatures · " + if (type == RoundtableWalletType.MUSIG2) "Taproot · MuSig2" else "Native SegWit · P2WSH")
            val pending = initial.pendingWork.copy(execution = RoundtableExecution(relayActive = true, retryAvailable = true))
            if (stage in listOf("members", "founder_review")) initial.copy(walletType = type, threshold = threshold,
                admittedJoinCount = if (stage == "members") 1 else 2, memberSeats = members,
                progress = progress, pendingWork = pending,
                seats = initial.seats.map { if (stage != "members") it.copy(status = InvitationSeatStatus.CLAIMED) else it })
            else RoundtableSnapshot.Joining("", "Waiting for remaining seats", walletType = type, threshold = threshold,
                tableName = initial.tableName, mySeatNumber = 2, memberSeats = members, progress = progress, pendingWork = pending)
        }
        "frost_setup_members", "frost_setup_creator", "frost_setup_joiner", "frost_setup_retaining", "frost_setup_verifying", "frost_setup_review", "frost_setup_approved", "frost_setup_finalizing", "frost_setup_stopped" -> {
            val initial = snapshot("formation_frost", network) as RoundtableSnapshot.CreatorFormation
            val reviewed = name in listOf("frost_setup_review", "frost_setup_approved", "frost_setup_finalizing")
            val approved = name in listOf("frost_setup_approved", "frost_setup_finalizing")
            val verifyingKey = name == "frost_setup_verifying"
            val waitingMembers = name == "frost_setup_members"
            val stopped = name == "frost_setup_stopped"
            val progress = initial.progress!!.copy(stage = if (stopped) RoundtableFormationStage.STOPPED else RoundtableFormationStage.WAITING_PARTICIPANTS,
                participantCount = 2, claimedSeats = if (waitingMembers) 1 else 2, completeRoster = false,
                ownJoinSaved = true, ownApprovalSaved = approved, canApprove = name == "frost_setup_review", canReject = !approved && !stopped,
                candidateId = if (reviewed) "c7".repeat(32) else null,
                policySummary = "2-of-2 · Taproot FROST", approvals = if (name == "frost_setup_finalizing") 2 else if (approved) 1 else 0,
                frost = initial.progress!!.frost!!.copy(stage = when (name) {
                    "frost_setup_members" -> RoundtableFrostFormationStage.WAITING_MEMBERS
                    "frost_setup_joiner" -> RoundtableFrostFormationStage.AGREEING_SETUP
                    "frost_setup_retaining" -> RoundtableFrostFormationStage.KEY_CONFIRMATIONS
                    "frost_setup_verifying" -> RoundtableFrostFormationStage.VERIFYING_RECOVERY
                    "frost_setup_review" -> RoundtableFrostFormationStage.REVIEW_WALLET
                    "frost_setup_approved", "frost_setup_finalizing" -> RoundtableFrostFormationStage.FINAL_AGREEMENT
                    "frost_setup_stopped" -> RoundtableFrostFormationStage.STOPPED
                    else -> RoundtableFrostFormationStage.KEY_CONTRIBUTIONS
                }, setupAgreed = !waitingMembers && name != "frost_setup_joiner", keyContributions = when {
                        reviewed || verifyingKey || name == "frost_setup_retaining" -> 2
                        waitingMembers || name == "frost_setup_joiner" -> 0
                        else -> 1
                    },
                    keyConfirmations = when {
                        reviewed || verifyingKey -> 2
                        name == "frost_setup_retaining" -> 1
                        else -> 0
                    },
                    recoveryVerified = reviewed, recoveryAcknowledgments = if (reviewed) 1 else null,
                    retirementBlocked = stopped || verifyingKey || name == "frost_setup_retaining"))
            val members = bitcoinReviewMembers(listOf(RoundtableMemberSeat(1, "a".repeat(64), publisherPublic = "c".repeat(64), claimed = true, name = "Marta"),
                RoundtableMemberSeat(2, "b".repeat(64), publisherPublic = "d".repeat(64), claimed = !waitingMembers, name = "Jon")), RoundtableWalletType.FROST, progress.candidateId)
            val pending = RoundtablePendingWork(formation = !stopped, execution = RoundtableExecution(relayActive = true, serviceEligible = true, retryAvailable = true))
            if (name in listOf("frost_setup_creator", "frost_setup_members")) initial.copy(
                tableName = "Open source fund", threshold = 2, participantCount = 2, admittedJoinCount = if (waitingMembers) 0 else 1,
                seats = listOf(InvitationSeatSnapshot(2, if (waitingMembers) InvitationSeatStatus.READY_TO_SHARE else InvitationSeatStatus.CLAIMED)),
                mySeatNumber = 1, memberSeats = members, progress = progress, pendingWork = pending)
            else RoundtableSnapshot.Joining("", "Waiting for the remaining seats", progress = progress,
                walletType = RoundtableWalletType.FROST, tableName = "Open source fund", threshold = 2, mySeatNumber = 2,
                memberSeats = members, pendingWork = pending)
        }
        "formation_frost" -> (snapshot("formation", network) as RoundtableSnapshot.CreatorFormation).copy(
            walletType = RoundtableWalletType.FROST, tableName = "Studio co-op", admittedJoinCount = 2,
            seats = listOf(InvitationSeatSnapshot(2, InvitationSeatStatus.CLAIMED), InvitationSeatSnapshot(3, InvitationSeatStatus.CLAIMED)),
            memberSeats = previewMembers(),
            progress = previewFormation().copy(claimedSeats = 3, completeRoster = true, frost = RoundtableFrostFormationProgress(
                RoundtableFrostFormationStage.KEY_CONTRIBUTIONS, true, 2, null, false, null,
                RoundtableFrostBackupState.REQUIRED, false,
                setupFingerprint = "d3".repeat(32), parametersFingerprint = "f4".repeat(32))),
        )
        "frost_proposals", "frost_review", "frost_recovery" -> {
            // Another member's payment arrives with its signed proposal; native then reports the threshold.
            val frost = RoundtableFrostStatus("needs_approval", false, false, false,
                false, false, 2, 0)
            val motion = reviewMotion.copy(status = reviewMotion.status.copy(frost = frost, signaturesCollected = 0, signaturesRequired = 2,
                nonceCollected = 2, nonceRequired = 2))
            walletSnapshot(WalletTab.WALLET, listOf(motion), if (name == "frost_review") RoundtableMotionDetail(motion,
                RoundtableMotionReviewFacts(2_000, 890, 155, 500, true, 250),
                authorityFingerprint = "frost-fixture-authority") else null).copy(walletType = RoundtableWalletType.FROST, tableName = "Studio co-op")
        }
        "formation", "resume_table", "founder_qr" -> RoundtableSnapshot.CreatorFormation(
            runtimeNotice = RUNTIME_READY,
            threshold = 2,
            participantCount = 3,
            admittedJoinCount = 1,
            seats = listOf(
                InvitationSeatSnapshot(2, InvitationSeatStatus.CLAIMED),
                InvitationSeatSnapshot(3, if (name == "founder_qr") InvitationSeatStatus.SHARE_SHEET_OPENED else InvitationSeatStatus.READY_TO_SHARE),
            ),
            progressMessage = "1 of 2 participants joined",
            // `claimedSeats` counts verified joins INCLUDING the founder's own seat, so one
            // admitted join (seat 2 CLAIMED, `admittedJoinCount = 1`) is two claimed seats.
            // At 1 the fixture asserted a joined seat the count denied; see `formingSeats`.
            progress = previewFormation().copy(claimedSeats = 2),
            pendingWork = RoundtablePendingWork(formation = true, execution = RoundtableExecution(relayActive = true)),
            tableName = TABLE_NAME, mySeatNumber = 1, memberSeats = previewMembers().map { if (it.seatNumber == 3) RoundtableMemberSeat(3) else it },
        )

        "joining" -> RoundtableSnapshot.Joining(
            runtimeNotice = RUNTIME_READY,
            progressMessage = "Waiting for people to join",
            progress = previewFormation(),
            pendingWork = RoundtablePendingWork(formation = true, execution = RoundtableExecution(relayActive = true)),
            tableName = TABLE_NAME, threshold = 2, mySeatNumber = 3,
            memberSeats = previewMembers().map { if (it.seatNumber == 2) RoundtableMemberSeat(2) else it },
        )

        "formation_sending" -> (snapshot("joining", network) as RoundtableSnapshot.Joining).copy(
            progressMessage = "Waiting to send your acceptance",
            progress = previewFormation().copy(localPublicationPending = true),
            pendingWork = RoundtablePendingWork(formation = true, publication = true,
                execution = RoundtableExecution(relayActive = true, serviceEligible = true, serviceDeadlineUnix = 1_788_870_000)),
        )
        "formation_reconnecting" -> (snapshot("formation_sending", network) as RoundtableSnapshot.Joining).copy(
            runtimeNotice = "The Nostr network is unavailable",
            pendingWork = RoundtablePendingWork(formation = true, publication = true,
                execution = RoundtableExecution(relayActive = true, retryAvailable = true)),
        )
        "formation_review" -> (snapshot("joining", network) as RoundtableSnapshot.Joining).copy(
            progressMessage = "Review the agreed wallet setup",
            memberSeats = bitcoinReviewMembers(previewMembers(), RoundtableWalletType.SCRIPT_MULTISIG, "1234567890abcdef".repeat(4)),
            progress = previewFormation().copy(stage = RoundtableFormationStage.WAITING_APPROVALS,
                claimedSeats = 3, completeRoster = true, approvals = 1, ownApprovalSaved = false,
                candidateId = "1234567890abcdef".repeat(4), canApprove = true, canReject = true,
                policySummary = "2 of 3 signatures · Native SegWit"),
        )
        "founder_review" -> (snapshot("formation", network) as RoundtableSnapshot.CreatorFormation).copy(
            admittedJoinCount = 2, seats = listOf(InvitationSeatSnapshot(2, InvitationSeatStatus.CLAIMED), InvitationSeatSnapshot(3, InvitationSeatStatus.CLAIMED)),
            progressMessage = "Review the agreed wallet setup",
            memberSeats = bitcoinReviewMembers(previewMembers(), RoundtableWalletType.SCRIPT_MULTISIG, "1234567890abcdef".repeat(4)),
            progress = (snapshot("formation_review", network) as RoundtableSnapshot.Joining).progress,
        )
        "formation_confirming", "formation_handoff" -> (snapshot("joining", network) as RoundtableSnapshot.Joining).copy(
            progressMessage = if (name == "formation_handoff") "Finishing wallet setup" else "Waiting for wallet confirmations",
            progress = previewFormation().copy(stage = if (name == "formation_handoff") RoundtableFormationStage.CERTIFIED_HANDOFF else RoundtableFormationStage.WAITING_APPROVALS,
                claimedSeats = 2, completeRoster = true, approvals = if (name == "formation_handoff") 3 else 2, ownApprovalSaved = true),
        )
        "formation_failure", "formation_conflicting_draft" -> RoundtableSnapshot.FormationFailed("", previewFormation().copy(
            stage = RoundtableFormationStage.STOPPED,
            failure = if (name == "formation_failure") RoundtableFormationFailure.SEAT_CONFLICT else RoundtableFormationFailure.CONFLICTING_DRAFT),
            tableName = TABLE_NAME, threshold = 2, mySeatNumber = 3, memberSeats = previewMembers())

        "invitation_review", "invitation_review_scanned" -> invitationReviewSnapshot(network)
        "invitation_review_checking" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.CHECKING)
        "invitation_review_incomplete" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.INCOMPLETE)
        "invitation_review_paused" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.PAUSED)
        "invitation_review_failed" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.FAILED).let { it.copy(facts = it.facts.copy(check = RoundtableInvitationCheck(reason = RoundtableInvitationCheckReason.REOPEN_REQUIRED)), acceptAvailable = false, decisionsAvailable = false) }
        "invitation_review_offline" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.UNAVAILABLE)
        "invitation_review_saving" -> invitationReviewSnapshot(network).copy(saving = true)
        "invitation_review_closed" -> invitationReviewSnapshot(network, RoundtableInvitationReviewStatus.CLOSED)
        "invitation_review_accepted" -> invitationReviewSnapshot(network).let { it.copy(facts = it.facts.copy(localDecision = RoundtableInvitationLocalDecision.ACCEPTED)) }
        "invitation_review_existing_wallet" -> invitationReviewSnapshot(network).copy(acceptAvailable = false)
        "canceled_local" -> cancellationSnapshot(network, localRejection = true)
        "canceled_remote", "canceled_creator", "canceled_joined" -> cancellationSnapshot(network, memberPresent = true)
        "canceled_observer" -> cancellationSnapshot(network)
        "canceled_partial" -> cancellationSnapshot(network, localRejection = true).copy(
            notification = RoundtableInvitationNotification(
                pendingCount = 1,
                relayCount = 3,
                acknowledgedRelayCount = 1,
                retryAtSeconds = 1_788_870_000L,
                runnable = true,
            ),
        )
        "canceled_delivered" -> cancellationSnapshot(network, localRejection = true).copy(
            notification = RoundtableInvitationNotification(relayCount = 3, acknowledgedRelayCount = 3),
        )
        "canceled_paused" -> cancellationSnapshot(network, localRejection = true).copy(
            notification = RoundtableInvitationNotification(pendingCount = 1, relayCount = 3, paused = true),
        )
        "canceled_unrelated_wallet" -> cancellationSnapshot(network).copy(canStartNewTable = false)
        "canceled_finalizing", "canceled_stopped", "canceled_authority_unavailable" -> cancellationSnapshot(network).let { snapshot ->
            val delivery = when (name) {
                "canceled_finalizing" -> previewDelivery(RoundtableDeliveryPhase.FINALIZING, 3)
                "canceled_stopped" -> previewDelivery(RoundtableDeliveryPhase.STOPPED, 3)
                else -> previewDelivery().copy(localReceipts = listOf(RoundtableLocalReceipt(3, RoundtableLocalReceiptStatus.AUTHORITY_UNAVAILABLE)))
            }
            snapshot.copy(cancellation = snapshot.cancellation.copy(delivery = delivery), notification = snapshot.notification.copy(delivery = delivery))
        }
        "welcome_canceled" -> RoundtableSnapshot.Welcome(
            runtimeNotice = RUNTIME_READY,
            invitationImportAvailable = true,
            walletRelayUrls = PREVIEW_WALLET_RELAYS,
            canceledAttempts = listOf(cancellationSnapshot(network, localRejection = true).cancellation),
            notification = RoundtableInvitationNotification(pendingCount = 1, relayCount = 3, acknowledgedRelayCount = 1, paused = true),
        )

        "proposals_many", "proposals_browse", "proposal_overlap", "proposal_declined", "proposal_resume", "proposal_draft",
        "proposal_closed_notice", "proposal_decline_pending" -> proposalFixture(name)
        "wallet" -> walletSnapshot(WalletTab.WALLET)
        "activity", "activity_pending" -> walletSnapshot(
            WalletTab.WALLET,
            motions = listOf(reviewMotion, confirmedMotion),
        )
        "activity_sent" -> walletSnapshot(WalletTab.WALLET, motions = emptyList()).copy(
            tableName = "MuSig test",
            threshold = 2,
            participantCount = 2,
            transactions = listOf(RoundtableWalletTransaction(
                CONFIRMED_MOTION_ID, -10_000, 200, false, true, 1_789_771_620L,
            )),
        )
        "payments_empty" -> walletSnapshot(WalletTab.WALLET, motions = emptyList())
        "payments" -> walletSnapshot(
            selectedTab = WalletTab.WALLET,
            motions = listOf(reviewMotion, confirmedMotion),
        )
        "review" -> walletSnapshot(
            selectedTab = WalletTab.WALLET,
            motions = listOf(reviewMotion, confirmedMotion),
            selectedMotion = RoundtableMotionDetail(
                summary = reviewMotion,
                review = RoundtableMotionReviewFacts(
                    totalInputSats = 2_000,
                    changeSats = 890,
                    maximumFinalizedVbytes = 155,
                    maximumFeeRateSatsPerKwu = 500,
                    explicitlyRbf = true,
                    absoluteLockTime = 250,
                ),
            ),
        )
        "details" -> walletSnapshot(WalletTab.TABLE)

        // The payment review while this table's own Ledger signs it: native still permits Decline
        // (nothing is latched yet), and the screen is what withholds it while the device works.

        "runtime_error" -> RoundtableSnapshot.Welcome(
            runtimeNotice = "The protected RoundTable session could not be resumed",
            invitationImportAvailable = false,
        )
        else -> RoundtableSnapshot.Welcome(
            runtimeNotice = RUNTIME_READY,
            invitationImportAvailable = true,
            walletRelayUrls = PREVIEW_WALLET_RELAYS,
        )
    }

    /** One distinct payment per occupied signing target, in the motion id's own shape. */
    private fun capacityPaymentId(index: Int) = (index + 1).toString(16).padStart(12, '0') + "0".repeat(52)

    private val PREVIEW_WALLET_RELAYS = listOf("wss://relay.damus.io/", "wss://nos.lol/", "wss://relay.primal.net/")

    private const val RUNTIME_READY = "Native RoundTable runtime ready"
    private const val RECEIVE_ADDRESS = "bcrt1q6jhw4gzcxpz05esjrpzdzd9awp8p0s9uw4qgx9"
    private const val RECIPIENT_ADDRESS = "bcrt1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"
    private const val REVIEW_MOTION_ID =
        "11d9463674a068c56de2014fe931a25b8f81b587965433d85b786ebfdac6f4ec"
    private const val CONFIRMED_MOTION_ID =
        "8591ff2ab5e69127aabd3b1d725b83f5f11217cb00f14a51a84b379064d624c0"
    private const val TABLE_NAME = "Ski trip fund"
    // Public example keys from the BIP-328 vector; no private material in fixtures.
    private fun bitcoinReviewMembers(members: List<RoundtableMemberSeat>, type: RoundtableWalletType,
        candidateId: String?): List<RoundtableMemberSeat> = members.map { member ->
        val index = (member.seatNumber - 1) % previewBitcoinKeys.size
        member.copy(bitcoinKey = candidateId?.let { candidate ->
            if (type == RoundtableWalletType.FROST) RoundtableMemberBitcoinKey.Frost(candidate,
                previewBitcoinKeys[index], previewBitcoinKeys.last())
            else RoundtableMemberBitcoinKey.Hd(candidate, previewBitcoinKeys[index], previewBitcoinXpubs[index],
                listOf("d90c6a4f", "a762f341", "830192ae")[index], "m/48'/1'/0'/2'")
        })
    }
    private val previewBitcoinKeys = listOf(
        "0352dbf1a1d0ef78df97fa3bc2a0276d27d6cd80f243419e390d7f5df28cf977d9",
        "0367ac2f413440e43c112b2db1f652d0b628ac14564aba4d7ea90165f81d52760a",
        "03e4da2d0c9bdeeded391644edb01c71c807abaafe2e35041bfd806d7af6af059a")
    private val previewBitcoinXpubs = listOf(
        "tpubDE7NQymr4AFtewpAsWtnreyq9ghkzQBXpCZjWLFVRAvnbf7vya2eMTvT2fPapNqL8SuVvLQdbUbMfWLVDCZKnsEBqp6UK93QEzL8Ck23AwF",
        "tpubDFAqEGNyad35aBCKUAXbQGDjdVhNueno5ZZVEn3sQbW5ci457gLR7HyTmHBg93oourBssgUxuWz1jX5uhc1qaqFo9VsybY1J5FuedLfm4dK",
        "tpubD6NzVbkrYhZ4XgHkCEtfpuZPJDLaLPxu5ZBEtAbub9GcUX1mTS2t3eCnBaQqFP72F6Sdr6LkYSK7RSHasFxRSq6Vfa4Cn1g47oASGeLixXb")
    private fun previewMembers(count: Int = 3): List<RoundtableMemberSeat> = (1..count).map { seat ->
        RoundtableMemberSeat(seat, (seat + 4).toString().repeat(64), (seat + 1).toString().repeat(64), true,
            listOf("Marta", "José", "Bob", null, "Mina").getOrNull(seat - 1))
    }
    private const val INVITATION_FINGERPRINT =
        "8f17acb093e462dd5a74867f6d2c96e023be78f134dc2a7e6a9d457cfee63921"

    private fun previewFormation() = RoundtableFormationProgress(
        stage = RoundtableFormationStage.WAITING_PARTICIPANTS, claimedSeats = 1, completeRoster = false,
        approvals = null, ownJoinSaved = true, ownApprovalSaved = false, participantCount = 3,
    )

    private fun previewDelivery(phase: RoundtableDeliveryPhase = RoundtableDeliveryPhase.COLLECTING, received: Int = 2) =
        RoundtableDeliveryProgress(phase, received, 3, listOf(RoundtableLocalReceipt(3, RoundtableLocalReceiptStatus.RECORDED)))

    private fun invitationReviewSnapshot(
        network: String,
        status: RoundtableInvitationReviewStatus = RoundtableInvitationReviewStatus.NO_REJECTION_OBSERVED,
    ): RoundtableSnapshot.InvitationReview = RoundtableSnapshot.InvitationReview(
        runtimeNotice = RUNTIME_READY,
        facts = RoundtableInvitationFacts(
            reviewId = "preview-invitation",
            tableFingerprint = INVITATION_FINGERPRINT,
            network = network,
            seatNumber = 3,
            threshold = 2,
            participantCount = 3,
            formationRelayUrls = listOf("wss://relay.minibolt.info/"),
            walletRelayUrls = PREVIEW_WALLET_RELAYS,
            founderPublic = "5c6b1792078eae6ed973a2e85dc27020138a5e0ba626e9629c3c7f45087b0d42",
            localDecision = RoundtableInvitationLocalDecision.UNDECIDED,
            status = status,
            tableName = TABLE_NAME, founderName = "Marta", initialMemberName = "Bob", attachmentDigest = "d".repeat(64),
        ),
    )

    private fun cancellationSnapshot(
        network: String,
        localRejection: Boolean = false,
        memberPresent: Boolean = false,
    ): RoundtableSnapshot.Canceled = RoundtableSnapshot.Canceled(
        runtimeNotice = RUNTIME_READY,
        cancellation = RoundtableCancellation(
            contextFingerprint = INVITATION_FINGERPRINT,
            network = network,
            rejectingSeat = 3,
            localRejection = localRejection,
            memberPresent = memberPresent,
            delivery = previewDelivery(),
            tableName = TABLE_NAME, threshold = 2, participantCount = 3, initialMemberName = "Bob",
        ),
        notification = if (localRejection) {
            RoundtableInvitationNotification(pendingCount = 1, relayCount = 3, runnable = true, delivery = previewDelivery())
        } else RoundtableInvitationNotification(delivery = previewDelivery()),
        canStartNewTable = true,
    )

    private fun proposalFixtureRows(count: Int) = (0 until count).map { index ->
        reviewMotion.copy(id = if (index == 0) REVIEW_MOTION_ID else (index + 1).toString(16).padStart(12, '0') + "0".repeat(52),
            amountSats = 25_000L + index * 1_000L, needsReview = index % 3 != 0,
            canApproveAndSign = false, incarnation = 1, proposerSeat = if (index % 2 == 0) 2 else 3)
    }

    /** Explicit presentation fixtures, not evidence that a native decision or signature occurred. */
    private fun proposalFixture(name: String): RoundtableSnapshot.Wallet {
        val rows = proposalFixtureRows(8)
        val ownDraft = name == "proposal_draft"
        val resume = name == "proposal_resume"
        val declined = name == "proposal_declined"
        val motion = rows.first().copy(needsReview = !resume, needsResume = resume,
            isPrivateDraft = ownDraft, proposerSeat = if (ownDraft) 1 else 2,
            direction = if (ownDraft) RoundtableMotionDirection.PROPOSED_BY_YOU else RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER,
            canApproveAndSign = !resume,
            status = rows.first().status.copy(signedByThisDevice = resume, signaturesCollected = if (ownDraft) 0 else 1))
        val notices = when (name) {
            "proposal_closed_notice" -> RoundtableProposalNotices(11, 14,
                rows.mapIndexed { index, row -> RoundtableProposalClosureNotice(index + 7L, row.id,
                    row.amountSats, row.recipientAddress,
                    RoundtableProposalClosureReason.DECLINED, listOf(2, 3)) })
            else -> RoundtableProposalNotices()
        }
        val detail = RoundtableMotionDetail(motion, RoundtableMotionReviewFacts(100_000, 74_890, 155, 500, true, 0),
            incarnation = 1, lifecycleGeneration = 1, authorityFingerprint = "fixture-authority",
            members = listOf(RoundtableProposalMemberDecision(1, if (resume) RoundtableOwnContribution.COMPLETE else RoundtableOwnContribution.NONE, false),
                RoundtableProposalMemberDecision(2, if (ownDraft || resume) RoundtableOwnContribution.NONE else RoundtableOwnContribution.COMPLETE, false),
                RoundtableProposalMemberDecision(3, RoundtableOwnContribution.NONE, declined)),
            canDecline = !resume && !ownDraft, canDiscard = ownDraft, canResume = resume,
            pauseGeneration = if (resume) 1 else 0,
            overlapCount = if (name == "proposal_overlap") 40 else 0,
            overlapFingerprint = "fixture-overlap".takeIf { name == "proposal_overlap" },
            overlaps = if (name == "proposal_overlap") rows.drop(1) else emptyList(),
            delivery = null)
        return walletSnapshot(WalletTab.WALLET,
            if (name == "proposal_decline_pending") rows.drop(1) else listOf(motion) + rows.drop(1), detail.takeIf {
            name in setOf("proposal_overlap", "proposal_declined", "proposal_resume", "proposal_draft")
        }).copy(proposalOverview = RoundtableProposalOverview(
            if (name == "proposal_decline_pending") 39 else 40,
            if (name == "proposal_decline_pending") 24 else 25, 1,
            if (name == "proposal_decline_pending") 25 else 26,
            rows.filter { it.needsReview }, 1, true, notices))
    }

    private fun walletSnapshot(
        selectedTab: WalletTab,
        motions: List<RoundtableMotionSummary> = listOf(reviewMotion),
        selectedMotion: RoundtableMotionDetail? = null,
    ): RoundtableSnapshot.Wallet = RoundtableSnapshot.Wallet(
        runtimeNotice = RUNTIME_READY,
        role = RoundtableParticipantRole.FOUNDER,
        selectedTab = selectedTab,
        threshold = 2,
        participantCount = 3,
        tableName = TABLE_NAME, mySeatNumber = 1, memberSeats = previewMembers(),
        confirmedBalanceSats = 1_250_000,
        pendingBalanceSats = 25_000,
        receiveAddress = RECEIVE_ADDRESS,
        identity = RoundtableWalletIdentity(
            proof = RoundtableFormationProof.Legacy(
                certificateCommitment = "a".repeat(64),
                manifestCommitment = "b".repeat(64),
            ),
            walletId = "c".repeat(64),
            externalDescriptorChecksum = "rtblx001",
            internalDescriptorChecksum = "rtbli001",
        ),
        motions = motions,
        transactions = listOf(
            RoundtableWalletTransaction("e".repeat(64), 25_000, null, false, false, null),
            RoundtableWalletTransaction(CONFIRMED_MOTION_ID, -82_742, 242, false, true, 1_788_870_000L),
            RoundtableWalletTransaction("f".repeat(64), 1_332_742, null, false, true, 1_788_860_000L),
        ),
        backendHealth = RoundtableBackendHealth.READY,
        formationProgress = previewFormation().copy(stage = RoundtableFormationStage.READY,
            claimedSeats = 2, completeRoster = true, approvals = 3,
            delivery = previewDelivery(RoundtableDeliveryPhase.STOPPED, 3)),
        selectedMotion = selectedMotion,
    )

    private fun musig2Snapshot(name: String): RoundtableSnapshot.Wallet {
        val state = when (name) {
            "musig2_review" -> "needs_approval"
            "musig2_preparing" -> "waiting_for_nonces"
            "musig2_signatures" -> "waiting_for_signatures"
            "musig2_unlock" -> "needs_unlock"
            "musig2_resources" -> "resource_unavailable"
            "musig2_completion_recovery" -> "completion_unavailable"
            else -> "complete"
        }
        val approved = state != "needs_approval"
        val signed = state == "waiting_for_signatures" || state == "complete"
        val motion = reviewMotion.copy(
            needsReview = !approved, canApproveAndSign = state == "needs_approval",
            status = reviewMotion.status.copy(
                phase = if (approved) RoundtableMotionPhase.WAITING_FOR_OTHERS else RoundtableMotionPhase.REVIEW_REQUIRED,
                signedByThisDevice = signed, signaturesCollected = if (signed) 2 else 0, signaturesRequired = 3,
                // Native reports the threshold once the signed proposal is here; waiting_for_nonces means it is not.
                nonceCollected = if (state == "waiting_for_nonces") 0 else 3, nonceRequired = 3,
                musig2 = RoundtableMusig2Status(state, approved, approved, signed,
                    signed, false),
            ),
        )
        return walletSnapshot(WalletTab.WALLET, listOf(motion), RoundtableMotionDetail(
            motion, RoundtableMotionReviewFacts(2_000, 890, 155, 500, true, 250),
            authorityFingerprint = "musig2-fixture", canDecline = !signed,
        )).copy(walletType = RoundtableWalletType.MUSIG2, threshold = 3, participantCount = 3)
    }

    private val reviewMotion = RoundtableMotionSummary(
        id = REVIEW_MOTION_ID,
        direction = RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER,
        recipientAddress = RECIPIENT_ADDRESS,
        amountSats = 1_000,
        feeSats = 110,
        status = RoundtableMotionStatus(
            phase = RoundtableMotionPhase.REVIEW_REQUIRED,
            signedByThisDevice = false,
            signaturesCollected = 1,
            signaturesRequired = 2,
            transactionId = null,
            confirmations = 0,
            failure = null,
        ),
        paymentDetailsAvailable = true,
        canApproveAndSign = true,
    )

    private val confirmedMotion = RoundtableMotionSummary(
        id = CONFIRMED_MOTION_ID,
        direction = RoundtableMotionDirection.PROPOSED_BY_YOU,
        recipientAddress = "bcrt1q8wv2fk2a7lpdnrgwhm5859e4x6cm5hm80jhymy",
        amountSats = 82_500,
        feeSats = 242,
        status = RoundtableMotionStatus(
            phase = RoundtableMotionPhase.CONFIRMED,
            signedByThisDevice = true,
            signaturesCollected = 2,
            signaturesRequired = 2,
            transactionId = CONFIRMED_MOTION_ID,
            confirmations = 6,
            failure = null,
        ),
        paymentDetailsAvailable = true,
        canApproveAndSign = false,
    )
}
