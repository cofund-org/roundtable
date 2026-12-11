package org.roundtable

import androidx.compose.runtime.*

/** Host-facing presentation owner. Contains no native handles and never makes protocol decisions. */
class RoundtablePresentation(
    private val send: (RoundtableAction) -> Unit,
    capabilities: RoundtableHostCapabilities = RoundtableHostCapabilities(),
) {
    private data class SubmittedDraft(val walletId: String, val draft: RoundtableSendDraft, val navigation: Long)
    private val preparationDrafts = mutableMapOf<String, SubmittedDraft>()
    private var navigation = 0L
    var root: RoundtableSnapshot by mutableStateOf(RoundtableSnapshot.Welcome("", true, emptyList()))
        private set
    var workspace by mutableStateOf(RoundtableWorkspaceUiState(supportsMultipleTables = true))
        private set
    var createForm by mutableStateOf(RoundtableCreateForm())
        private set
    var invitationNames by mutableStateOf<Map<String, String>>(emptyMap())
        private set
    var showCreate by mutableStateOf(false)
        private set
    /** The join screen: somebody is about to choose an invitation file, and has chosen nothing. */
    var showJoin by mutableStateOf(false)
        private set
    /** The restore screen: a recovery file and twelve words, before anything is installed. */
    var showRestore by mutableStateOf(false)
        private set
    var hostCapabilities by mutableStateOf(capabilities)
        private set
    var invitationSource by mutableStateOf(RoundtableInvitationSource.UNKNOWN)
        private set
    var invitationScannerUiState by mutableStateOf<RoundtableInvitationScannerUiState?>(null)
        private set
    var invitationQrUiState by mutableStateOf<RoundtableInvitationQrUiState?>(null)
        private set
    var showWelcome by mutableStateOf(false)
        private set
    var message by mutableStateOf<String?>(null)
        private set
    var opening by mutableStateOf(true)
        private set
    private var wallets by mutableStateOf<Map<String, RoundtableWalletUiState>>(emptyMap())
    private var overlay by mutableStateOf<RoundtableSnapshot?>(null)
    private var invitationOperation: String? = null
    private var invitationSourceAttachmentDigest: String? = null
    val snapshot: RoundtableSnapshot get() = overlay ?: workspace.tables.firstOrNull { it.id == workspace.selectedTableId }?.snapshot ?: root
    val walletUiState: RoundtableWalletUiState get() = workspace.selectedTableId?.let(wallets::get) ?: wallets["single"] ?: RoundtableWalletUiState()

    fun showOpening() { opening = true }
    fun publishRoot(
        value: RoundtableSnapshot,
        source: RoundtableInvitationSource = RoundtableInvitationSource.UNKNOWN,
    ) {
        root = value
        if (value is RoundtableSnapshot.InvitationReview) retainInvitationSource(value, source)
        else if (overlay !is RoundtableSnapshot.InvitationReview) clearInvitationSource()
        opening = false
    }
    fun setInvitation(
        value: RoundtableSnapshot?,
        source: RoundtableInvitationSource = RoundtableInvitationSource.UNKNOWN,
    ) {
        workspace = workspace.copy(openInvitationContext = (value as? RoundtableSnapshot.Canceled)?.cancellation?.contextFingerprint)
        overlay = if (value is RoundtableSnapshot.InvitationReview) value.copy(saving = invitationOperation == value.facts.reviewId) else value
        if (value is RoundtableSnapshot.InvitationReview) retainInvitationSource(value, source)
        else if (value == null) clearInvitationSource()
        // A review must never arrive behind the join screen: the file the join screen was opened to
        // choose has now been read, and the decision outranks the route that asked for it.
        if (value != null) {
            navigation++
            showJoin = false
            showRestore = false
            invitationScannerUiState = null
        }
        opening = false
    }
    fun replaceHostCapabilities(value: RoundtableHostCapabilities) {
        if (!value.canScanInvitationQr) invitationScannerUiState = null
        if (!value.canDisplayInvitationQr) invitationQrUiState = null
        hostCapabilities = value
    }
    fun replaceInvitationScannerState(value: RoundtableInvitationScannerUiState?) {
        invitationScannerUiState = if (hostCapabilities.canScanInvitationQr) value else null
    }
    fun replaceInvitationQrState(value: RoundtableInvitationQrUiState?) {
        val previous = invitationQrUiState
        invitationQrUiState = value?.copy(
            locallyMarkedShared = value.locallyMarkedShared ||
                (previous?.seatNumber == value.seatNumber && previous.locallyMarkedShared),
        )?.takeIf {
            hostCapabilities.canDisplayInvitationQr && shareableInvitationSeat(it.seatNumber)
        }
    }
    private fun retainInvitationSource(
        review: RoundtableSnapshot.InvitationReview,
        source: RoundtableInvitationSource,
    ) {
        val key = review.facts.attachmentDigest
        if (source != RoundtableInvitationSource.UNKNOWN || invitationSourceAttachmentDigest != key) {
            invitationSource = source
            invitationSourceAttachmentDigest = key
        }
    }
    private fun clearInvitationSource() {
        invitationSource = RoundtableInvitationSource.UNKNOWN
        invitationSourceAttachmentDigest = null
    }
    fun publishMessage(value: String?) { message = value }
    /** As the shared host: a created table has used its form (the next starts empty, on the lowest rule); a failure keeps what was typed. */
    fun finishCreate(error: String?) {
        createForm = if (error == null) RoundtableCreateForm() else createForm.copy(saving = false)
        message = error
        if (error == null) showCreate = false
    }
    fun receiveTable(id: String, value: RoundtableSnapshot) {
        val old = workspace.tables.firstOrNull { it.id == id }
        val oldSnapshot = old?.snapshot
        val next = if (value is RoundtableSnapshot.Wallet && oldSnapshot is RoundtableSnapshot.Wallet)
            value.copy(selectedTab = oldSnapshot.selectedTab) else value
        val rows = if (old == null) workspace.tables + RoundtableTableSummary(id, next)
            else workspace.tables.map { if (it.id == id) it.copy(snapshot = next) else it }
        workspace = workspace.copy(tables = rows)
        if (next is RoundtableSnapshot.Wallet) editWallet(id) { ui ->
            if (ui.page == RoundtableWalletPage.REVIEW && (next.hasObservedPayment(ui.reviewId) || (next.selectedMotion == null &&
                next.recentTransactions.any { it.transactionId == ui.reviewId }))) ui.copy(
                    page = RoundtableWalletPage.ACTIVITY, browseProposals = false, activityId = ui.reviewId, reviewId = null, reviewPreview = null, reviewLoading = false)
            else ui
        }
        opening = false
        refreshVisibleProposals(id)
    }
    fun selectTable(id: String) {
        if (workspace.tables.none { it.id == id }) return
        navigation++
        overlay = null; showCreate = false; showJoin = false; showRestore = false; showWelcome = false
        invitationScannerUiState = null; invitationQrUiState = null
        clearInvitationSource()
        workspace = workspace.copy(selectedTableId = id, showTables = false, openInvitationContext = null)
        val wallet = snapshot as? RoundtableSnapshot.Wallet
        if (wallet != null && wallets[id]?.walletId != wallet.identity.walletId)
            wallets = wallets + (id to RoundtableWalletUiState(walletId = wallet.identity.walletId))
        refreshVisibleProposals(id)
    }
    fun replaceWorkspace(value: RoundtableWorkspaceUiState) { workspace = value; opening = false }
    fun replaceWalletState(id: String, value: RoundtableWalletUiState) { wallets = wallets + (id to value) }
    fun replaceCreateForm(value: RoundtableCreateForm) { createForm = value }
    fun setRoutes(create: Boolean, welcome: Boolean, join: Boolean = false, restore: Boolean = false) {
        navigation++
        showCreate = create; showWelcome = welcome; showJoin = join; showRestore = restore
    }
    private fun editWallet(id: String, update: (RoundtableWalletUiState) -> RoundtableWalletUiState) {
        val table = workspace.tables.firstOrNull { it.id == id }?.snapshot ?: root
        val wallet = table as? RoundtableSnapshot.Wallet ?: return
        val previous = wallets[id]?.takeIf { it.walletId == wallet.identity.walletId } ?: RoundtableWalletUiState(walletId = wallet.identity.walletId)
        val next = update(previous)
        if ((workspace.selectedTableId ?: "single") == id &&
            (previous.page != next.page || previous.reviewId != next.reviewId)) navigation++
        wallets = wallets + (id to next)
    }
    fun paymentPrepared(id: String, motionId: String) {
        val submitted = preparationDrafts.remove(id) ?: return
        editWallet(id) {
            if (submitted.walletId != it.walletId) return@editWallet it
            val consumed = submitted.draft == it.activeSendDraft
            val openReview = submitted.navigation == navigation && it.page == RoundtableWalletPage.SEND &&
                (workspace.selectedTableId ?: "single") == id && walletRouteVisible()
            (if (consumed) it.consumeSendDraft(motionId) else it).copy(page = if (openReview) RoundtableWalletPage.REVIEW else it.page,
                reviewId = if (openReview) motionId else it.reviewId, preparingPayment = false,
                reviewLoading = if (openReview) false else it.reviewLoading, sendError = null,
                recoveredPreparationId = motionId.takeIf { !openReview && consumed })
        }
    }
    /** Clear only the completed action's state; an older review must not finish a newer one. */
    fun effectFinished(id: String, action: RoundtableAction, error: String?) {
        when (action) {
            is RoundtableAction.PreparePayment -> {
                if (error != null) preparationDrafts.remove(id)
                editWallet(id) { it.copy(preparingPayment = false, sendError = error) }
            }
            is RoundtableAction.OpenMotion -> editWallet(id) {
                if (it.reviewId == action.motionId) it.copy(reviewLoading = false,
                    recoveredPreparationId = it.recoveredPreparationId.takeUnless { recovered -> error == null && recovered == action.motionId }) else it
            }
            RoundtableAction.BrowseProposals, RoundtableAction.ShowDismissedProposals, RoundtableAction.ShowCurrentProposals,
            RoundtableAction.LoadMoreProposals, RoundtableAction.LoadPreviousProposals, RoundtableAction.RefreshProposalPage ->
                // A successful effect is followed by its window. Keep the in-flight guard until
                // that window is adopted so incoming snapshots cannot start a duplicate read.
                if (error != null) editWallet(id) { it.copy(loadingProposals = false, proposalPageError = error) }
            is RoundtableAction.LoadProposalOverlaps -> editWallet(id) {
                val previous = it.proposalOperations[action.motionId] ?: RoundtableProposalOperation()
                it.copy(proposalOperations = it.proposalOperations + (action.motionId to previous.copy(overlapsLoading = false, overlapError = error)))
            }
            is RoundtableAction.AcceptInvitation, is RoundtableAction.RejectInvitation, is RoundtableAction.CloseInvitation -> {
                invitationOperation = null
                (overlay as? RoundtableSnapshot.InvitationReview)?.let { overlay = it.copy(saving = false) }
            }
            else -> {
                val motion = when (action) {
                    is RoundtableAction.ApproveAndSignMotion -> action.motionId
                    is RoundtableAction.DeclineMotion -> action.motionId
                    is RoundtableAction.ResumeMotion -> action.motionId
                    is RoundtableAction.DiscardPreparation -> action.motionId
                    is RoundtableAction.StopPaymentWork -> action.motionId
                    else -> null
                }
                if (motion != null) editWallet(id) {
                    val previous = it.proposalOperations[motion] ?: RoundtableProposalOperation()
                    it.copy(proposalOperations = it.proposalOperations + (motion to previous.copy(pending = false, error = error)))
                }
            }
        }
        if (id == workspace.selectedTableId) message = error
    }
    fun startNewTable(cancellation: RoundtableCancellation) {
        navigation++
        createForm = RoundtableCreateForm(RoundtableTableDraft(cancellation.tableName,
            RoundtableQuorum.from(cancellation.participantCount ?: 0, cancellation.threshold ?: 0) ?: RoundtableQuorum.DEFAULT, cancellation.initialMemberName))
        overlay = null
        showWelcome = false
        showCreate = true
        showJoin = false
        showRestore = false
        workspace = workspace.copy(showTables = false, openInvitationContext = null)
    }
    fun proposalPage(id: String, value: RoundtableProposalPage, reset: Boolean) {
        editWallet(id) { it.copy(proposalRows = if (reset) value.motions else (it.proposalRows + value.motions).distinctBy { row -> row.id },
            nextProposalCursor = value.nextCursor, proposalQueryRevision = value.revision, loadingProposals = false, proposalPageError = null) }
        refreshVisibleProposals(id)
    }
    fun proposalWindow(id: String, value: RoundtableProposalWindow, showingDismissed: Boolean) {
        value.validate()
        editWallet(id) {
            if (it.browseDismissedProposals != showingDismissed || value.revision < it.proposalQueryRevision) it
            else it.copy(proposalRows = value.motions,
                proposalRowCursors = value.motions.mapIndexed { index, row -> row.id to value.rowCursors[index] }.toMap(),
                nextProposalCursor = value.lastCursor.takeIf { value.hasNext },
                previousProposalCursor = value.firstCursor.takeIf { value.hasPrevious },
                proposalQueryRevision = value.revision, loadingProposals = false, proposalPageError = null)
        }
        refreshVisibleProposals(id)
    }

    private fun walletRouteVisible(): Boolean = !workspace.showTables && !showWelcome && !showCreate &&
        !showJoin && !showRestore && overlay == null

    private fun refreshVisibleProposals(id: String) {
        if ((workspace.selectedTableId ?: "single") != id || !walletRouteVisible()) return
        val wallet = snapshot as? RoundtableSnapshot.Wallet ?: return
        val ui = wallets[id] ?: return
        if (ui.walletId != wallet.identity.walletId || !ui.browseProposals || ui.page != RoundtableWalletPage.NONE ||
            wallet.selectedTab != WalletTab.WALLET || ui.loadingProposals || ui.proposalPageError != null) return
        if (wallet.proposalOverview?.revision?.let { it > ui.proposalQueryRevision } == true)
            dispatch(RoundtableAction.RefreshProposalPage)
    }
    fun proposalOverlaps(id: String, motionId: String, value: RoundtableProposalPage, authority: String, reset: Boolean) {
        editWallet(id) {
            val previous = it.proposalOperations[motionId] ?: RoundtableProposalOperation()
            it.copy(proposalOperations = it.proposalOperations + (motionId to previous.copy(overlaps = if (reset) value.motions else (previous.overlaps.orEmpty() + value.motions).distinctBy { row -> row.id },
                overlapCursor = value.nextCursor, overlapAuthority = authority, overlapsLoading = false)))
        }
    }
    /** Admission captures the table before delegating an effect; navigation never redirects it. */
    fun dispatch(incoming: RoundtableAction) {
        if (workspace.menus.isNotEmpty() && (incoming is RoundtableAction.SelectTable ||
                incoming is RoundtableAction.OpenTableMotion || incoming == RoundtableAction.StartTable ||
                incoming == RoundtableAction.JoinTable || incoming == RoundtableAction.OpenRestore))
            workspace = workspace.copy(menus = emptyList(), menuMessage = null)
        val captured = (incoming as? RoundtableAction.ForTable)?.tableId ?: workspace.selectedTableId
        val action = (incoming as? RoundtableAction.ForTable)?.action ?: incoming
        if (action is RoundtableAction.ForTable) return
        if (incoming is RoundtableAction.ForTable && (captured != workspace.selectedTableId || overlay != null)) return
        val id = captured ?: "single"
        val wallet = snapshot as? RoundtableSnapshot.Wallet
        val pending = snapshot as? RoundtableSnapshot.SetupPending
        val opening = snapshot as? RoundtableSnapshot.Opening
        if (opening != null && action.tableScoped() && action != RoundtableAction.BackToWelcome &&
            !(action == RoundtableAction.RetryOpenTable && !opening.waiting)) return
        if (pending != null && action.tableScoped() && action != RoundtableAction.BackToWelcome &&
            action != RoundtableAction.ResumeTable) return
        if (createForm.saving && (action is RoundtableAction.EditCreateDraft || action == RoundtableAction.SubmitCreateTable || action == RoundtableAction.BackToWelcome)) return
        if (action == RoundtableAction.ShowTables ||
            action == RoundtableAction.BackToWelcome || action == RoundtableAction.StartTable ||
            action == RoundtableAction.JoinTable || action == RoundtableAction.OpenRestore) navigation++
        when (action) {
            is RoundtableAction.OpenTableMenu -> { workspace = workspace.openMenu(action.menu); return }
            RoundtableAction.CloseTableMenu -> { workspace = workspace.closeMenu(); return }
            is RoundtableAction.ConfirmUnload, is RoundtableAction.SaveRecoveryForUnload -> return // Only a host with a protected catalog can unload a seat.
            is RoundtableAction.DeveloperLog -> { send(action); return }
            is RoundtableAction.CheckSavedSignatures -> { send(action); return }
            is RoundtableAction.ScanRecoveryWallet, RoundtableAction.RetryPreparationRecovery -> { send(action); return }
            RoundtableAction.OpenInvitationScanner -> {
                if (!hostCapabilities.canScanInvitationQr || !showJoin ||
                    workspace.hasInvitationDecision(snapshot)) return
                invitationScannerUiState = RoundtableInvitationScannerUiState()
            }
            RoundtableAction.CloseInvitationScanner -> {
                if (invitationScannerUiState == null) return
                invitationScannerUiState = null
            }
            RoundtableAction.ShowTables -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                workspace = workspace.copy(showTables = true, openInvitationContext = null); showCreate = false; showJoin = false; showRestore = false; overlay = null
                clearInvitationSource()
                return
            }
            is RoundtableAction.SelectTable -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                selectTable(action.tableId); send(action); return
            }
            is RoundtableAction.OpenTableMotion -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                selectTable(action.tableId)
                dispatch(RoundtableAction.ForTable(action.tableId, RoundtableAction.OpenMotion(action.motionId)))
                return
            }
            is RoundtableAction.StartNewTable -> {
                val cancellation = when (val value = snapshot) {
                    is RoundtableSnapshot.Canceled -> value.cancellation.takeIf { it.contextFingerprint == action.contextFingerprint }
                    is RoundtableSnapshot.Welcome -> value.canceledAttempts.firstOrNull { it.contextFingerprint == action.contextFingerprint }
                    else -> null
                } ?: return
                startNewTable(cancellation)
                return
            }
            RoundtableAction.StartTable -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                showCreate = true; showJoin = false; showRestore = false; showWelcome = false; workspace = workspace.copy(showTables = false)
                clearInvitationSource()
                return
            }
            // UI-local, exactly like StartTable: it opens a screen and sends nothing native.
            RoundtableAction.JoinTable -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                showJoin = true; showCreate = false; showRestore = false; showWelcome = false; workspace = workspace.copy(showTables = false)
                clearInvitationSource()
                return
            }
            RoundtableAction.OpenRestore -> {
                if (invitationScannerUiState != null) dispatch(RoundtableAction.CloseInvitationScanner)
                if (invitationQrUiState != null) dispatch(RoundtableAction.CloseInvitationQr)
                showRestore = true; showJoin = false; showCreate = false; showWelcome = false; workspace = workspace.copy(showTables = false)
                clearInvitationSource()
                return
            }
            is RoundtableAction.EditCreateDraft -> { createForm = createForm.edited(action.draft); return }
            is RoundtableAction.EditRestoreWords, RoundtableAction.SubmitRestore, RoundtableAction.CancelRestore, is RoundtableAction.ClearMatchedRestoreFile, RoundtableAction.RevealRecoveryWords, RoundtableAction.ConfirmRecoveryWords, RoundtableAction.SaveRecoveryFile, RoundtableAction.CopyRecoveryDescriptor, RoundtableAction.OpenFormedWallet, RoundtableAction.ReexportRecoveryKit, RoundtableAction.RevealSettingsSeed, RoundtableAction.ConfirmSettingsSeedReveal, RoundtableAction.CloseSettingsSeed, RoundtableAction.CopyCoinEscapeDescriptor, is RoundtableAction.ExportWatchOnly -> return
            RoundtableAction.SubmitCreateTable -> {
                val previous = createForm; createForm = previous.submitted()
                if (previous.canCreate) dispatch(RoundtableAction.CreateTable(previous.draft.copy(initialMemberName = optionalInitialMemberName(previous.draft.initialMemberName))))
                return
            }
            is RoundtableAction.CreateTable -> {
                if (tableNameProblem(action.draft.name) != null || initialMemberNameProblem(action.draft.initialMemberName) != null || createForm.saving) return
                createForm = createForm.copy(draft = action.draft, saving = true)
            }
            is RoundtableAction.EditInvitationName -> {
                val review = snapshot as? RoundtableSnapshot.InvitationReview ?: return
                if (!review.saving && review.facts.draftKey == action.draftKey && review.facts.localDecision == RoundtableInvitationLocalDecision.UNDECIDED)
                    invitationNames = invitationNames + (action.draftKey to action.name)
                return
            }
            RoundtableAction.BackToWelcome -> {
                if (invitationQrUiState != null) {
                    dispatch(RoundtableAction.CloseInvitationQr)
                    return
                }
                if (invitationScannerUiState != null) {
                    dispatch(RoundtableAction.CloseInvitationScanner)
                    return
                }
                // Ahead of the create branch, and shaped exactly like it.
                if (showJoin) { showJoin = false; workspace = workspace.copy(showTables = workspace.tables.isNotEmpty()); return }
                if (showRestore) { showRestore = false; workspace = workspace.copy(showTables = workspace.tables.isNotEmpty()); return }
                if (showCreate) { showCreate = false; workspace = workspace.copy(showTables = workspace.tables.isNotEmpty()); return }
                val review = overlay as? RoundtableSnapshot.InvitationReview
                if (review != null) { dispatch(RoundtableAction.CloseInvitation(review.facts.reviewId)); return }
                workspace = workspace.copy(showTables = workspace.tables.isNotEmpty()); showWelcome = workspace.tables.isEmpty(); return
            }
            RoundtableAction.ResumeTable -> { showWelcome = false; return }
            is RoundtableAction.SelectTab -> {
                if (wallet != null) {
                    if (walletUiState.page != RoundtableWalletPage.REVIEW &&
                        !(wallet.selectedTab == WalletTab.TABLE && walletUiState.page == RoundtableWalletPage.ACTIVITY)) {
                        navigation++
                        editWallet(id) { it.copy(page = RoundtableWalletPage.NONE, browseProposals = false, activityId = null) }
                    }
                }
                if (wallet != null) { val value = wallet.copy(selectedTab = action.tab); if (captured == null) root = value else receiveTable(id, value).also {
                    workspace = workspace.copy(tables = workspace.tables.map { if (it.id == id) it.copy(snapshot = value) else it })
                } }
                return
            }
            is RoundtableAction.ReviewReplacement -> {
                val current = wallet ?: return
                editWallet(id) { it.openReplacement(current, action) ?: it }
                return
            }
            is RoundtableAction.OpenWalletPage -> {
                if (wallet?.identity?.walletId != action.walletId || action.page == RoundtableWalletPage.ACTIVITY) return
                if (walletUiState.page == RoundtableWalletPage.REVIEW) dispatch(RoundtableAction.CloseMotion)
                editWallet(id) { it.copy(page = action.page, sendError = null, activityId = null, replacementDraft = null) }
                return
            }
            is RoundtableAction.OpenActivity -> {
                if (wallet?.identity?.walletId != action.walletId || walletUiState.browseProposals) return
                if (walletUiState.page !in setOf(RoundtableWalletPage.NONE, RoundtableWalletPage.REVIEW, RoundtableWalletPage.ACTIVITY)) return
                if (wallet.recentTransactions.none { it.transactionId == action.transactionId }) return
                if (walletUiState.page == RoundtableWalletPage.REVIEW) dispatch(RoundtableAction.CloseMotion)
                editWallet(id) { it.copy(page = RoundtableWalletPage.ACTIVITY, activityId = action.transactionId) }
                return
            }
            is RoundtableAction.BackToWallet -> {
                if (wallet?.identity?.walletId != action.walletId) return
                if (walletUiState.page == RoundtableWalletPage.REVIEW) dispatch(RoundtableAction.CloseMotion)
                else editWallet(id) { it.copy(page = RoundtableWalletPage.NONE, activityId = null) }
                refreshVisibleProposals(id)
                return
            }
            is RoundtableAction.EditSendDraft -> { if (wallet?.identity?.walletId == action.walletId) editWallet(id) { it.editActiveSendDraft(action.draft) }; return }
            is RoundtableAction.PreparePayment -> {
                if (wallet?.identity?.walletId != action.walletId || walletUiState.preparingPayment ||
                    action.recoveryParent != walletUiState.activeSendDraft.recoveryParent) return
                preparationDrafts[id] = SubmittedDraft(action.walletId, walletUiState.activeSendDraft, navigation)
                editWallet(id) { it.copy(preparingPayment = true, sendError = null) }
            }
            is RoundtableAction.ProposalBrowserAnchor -> { if (wallet?.identity?.walletId == action.walletId) editWallet(id) { it.copy(browserAnchorId = action.motionId, browserAnchorCursor = it.proposalRowCursors[action.motionId]) }; return }
            is RoundtableAction.SelectProposalPreview -> { if (wallet?.identity?.walletId == action.walletId) editWallet(id) { it.copy(proposalAnchorId = action.motionId, proposalAnchorIndex = action.index) }; return }
            is RoundtableAction.OpenMotion -> {
                if (wallet?.hasObservedPayment(action.motionId) == true) {
                    editWallet(id) { it.copy(page = RoundtableWalletPage.ACTIVITY, activityId = action.motionId,
                        browseProposals = false, reviewId = null, reviewPreview = null, reviewLoading = false) }
                    return
                }
                if (walletUiState.reviewId == action.motionId && walletUiState.reviewLoading) return
                editWallet(id) { it.copy(page = RoundtableWalletPage.REVIEW, reviewId = action.motionId, reviewLoading = true,
                    reviewPreview = (wallet?.motions.orEmpty() + it.proposalRows).firstOrNull { row -> row.id == action.motionId }?.copy(canApproveAndSign = false)) } }
            RoundtableAction.CloseMotion -> { editWallet(id) { it.copy(page = RoundtableWalletPage.NONE, reviewId = null, reviewLoading = false, reviewPreview = null, activityId = null) } }
            RoundtableAction.BrowseProposals -> { editWallet(id) { it.copy(browseProposals = true, browseDismissedProposals = false, loadingProposals = true) } }
            RoundtableAction.ShowDismissedProposals -> { editWallet(id) { it.copy(browseProposals = true, browseDismissedProposals = true,
                proposalRows = emptyList(), browserAnchorCursor = null, loadingProposals = true) } }
            RoundtableAction.ShowCurrentProposals -> { editWallet(id) { it.copy(browseProposals = true, browseDismissedProposals = false,
                proposalRows = emptyList(), browserAnchorCursor = null, loadingProposals = true) } }
            RoundtableAction.CloseProposalBrowser -> { editWallet(id) { it.copy(browseProposals = false, browseDismissedProposals = false) }; return }
            RoundtableAction.LoadMoreProposals, RoundtableAction.LoadPreviousProposals, RoundtableAction.RefreshProposalPage -> {
                if (walletUiState.loadingProposals) return
                editWallet(id) { it.copy(loadingProposals = true, proposalPageError = null) }
            }
            is RoundtableAction.LoadProposalOverlaps -> {
                if (walletUiState.proposalOperations[action.motionId]?.overlapsLoading == true) return
                editWallet(id) { val op = it.proposalOperations[action.motionId] ?: RoundtableProposalOperation(); it.copy(proposalOperations = it.proposalOperations + (action.motionId to op.copy(overlapsLoading = true))) }
            }
            is RoundtableAction.OpenInvitationQr -> {
                if (!hostCapabilities.canDisplayInvitationQr || !shareableInvitationSeat(action.seatNumber)) return
                invitationQrUiState = RoundtableInvitationQrUiState(action.seatNumber)
            }
            RoundtableAction.CloseInvitationQr -> {
                if (invitationQrUiState == null) return
                invitationQrUiState = null
            }
            is RoundtableAction.MarkInvitationQrShared -> {
                val visible = invitationQrUiState
                if (!hostCapabilities.canDisplayInvitationQr || visible?.seatNumber != action.seatNumber ||
                    !shareableInvitationSeat(action.seatNumber)) return
                invitationQrUiState = visible.copy(locallyMarkedShared = true)
            }
            is RoundtableAction.AcceptInvitation, is RoundtableAction.RejectInvitation, is RoundtableAction.CloseInvitation -> {
                val review = snapshot as? RoundtableSnapshot.InvitationReview ?: return
                val reviewId = when (action) {
                    is RoundtableAction.AcceptInvitation -> action.reviewId
                    is RoundtableAction.RejectInvitation -> action.reviewId
                    is RoundtableAction.CloseInvitation -> action.reviewId
                }
                if (reviewId != review.facts.reviewId || invitationOperation != null) return
                invitationOperation = reviewId
                overlay = review.copy(saving = true)
            }
            is RoundtableAction.ApproveAndSignMotion -> { if (!beginOperation(id, action.motionId)) return }
            is RoundtableAction.DeclineMotion -> { if (!beginOperation(id, action.motionId)) return }
            is RoundtableAction.ResumeMotion -> { if (!beginOperation(id, action.motionId)) return }
            is RoundtableAction.ResolveLeavePayment -> Unit
            is RoundtableAction.DiscardPreparation -> { if (!beginOperation(id, action.motionId)) return }
            is RoundtableAction.StopPaymentWork -> { if (!beginOperation(id, action.motionId)) return }
            // Every remaining case is an explicit native/system effect, never silently ignored.
            RoundtableAction.RetryOpenTable, RoundtableAction.RetryFormation, is RoundtableAction.ApproveFormation, RoundtableAction.RejectFormation, is RoundtableAction.ConfigureWalletRelays,
            RoundtableAction.SelectInvitation, RoundtableAction.PickRestoreFile, is RoundtableAction.DismissCancellation,
            is RoundtableAction.ViewCancellation, is RoundtableAction.RetryCancellation, is RoundtableAction.ShareInvitation,
            RoundtableAction.SyncWallet, RoundtableAction.RetryWalletUpdates, is RoundtableAction.AcknowledgeProposalClosures,
            RoundtableAction.CheckProposalCommandResult, RoundtableAction.RefreshMotions, is RoundtableAction.HideProposal, is RoundtableAction.RestoreProposal -> Unit
            is RoundtableAction.ForTable -> return
        }
        message = null
        send(if (captured != null && action.tableScoped()) RoundtableAction.ForTable(captured, action) else action)
        if (action == RoundtableAction.CloseMotion) refreshVisibleProposals(id)
    }
    private fun shareableInvitationSeat(seatNumber: Int): Boolean {
        val formation = snapshot as? RoundtableSnapshot.CreatorFormation ?: return false
        val seat = formation.seats.firstOrNull { it.seatNumber == seatNumber } ?: return false
        return seat.status != InvitationSeatStatus.CLAIMED &&
            seat.status != InvitationSeatStatus.NO_LONGER_AVAILABLE
    }
    private fun beginOperation(id: String, motionId: String): Boolean {
        if (wallets[id]?.reviewLoading == true || wallets[id]?.proposalOperations?.get(motionId)?.pending == true) return false
        editWallet(id) { it.copy(proposalOperations = it.proposalOperations + (motionId to RoundtableProposalOperation(pending = true))) }
        return true
    }
}
