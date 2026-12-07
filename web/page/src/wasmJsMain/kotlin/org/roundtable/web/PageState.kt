package org.roundtable.web

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableCreateForm
import org.roundtable.RoundtableDeveloperLogUiState

import org.roundtable.RoundtableHostCapabilities
import org.roundtable.RoundtableHostToPage
import org.roundtable.RoundtablePageRoundTrip
import org.roundtable.RoundtableInvitationQrUiState
import org.roundtable.RoundtableInvitationScannerUiState
import org.roundtable.RoundtableInvitationSource
import org.roundtable.RoundtableRecoveryKit
import org.roundtable.RoundtableRestoreDraft
import org.roundtable.RoundtableSettingsSeed
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletUiState
import org.roundtable.RoundtableWorkspaceUiState
import org.roundtable.ui.qr.QrCode
import org.roundtable.ui.qr.QrInvitationTransport

/**
 * The latest of everything the host has published, for the screens to draw. On Android and
 * the desktop the screens read these straight from the view model; here the view model is in
 * the engine's worker and each value arrives as a message.
 */
class PageState(private val perform: (RoundtableHostToPage) -> Unit) {
    /** Keep the page's original loader while the catalog or the selected table is opening. */
    internal val awaitingStartupDestination: Boolean
        get() {
            if (failure != null || openFailed || openElsewhere) return false
            if (!opened) return true
            return (snapshot as? RoundtableSnapshot.Opening)?.waiting == true &&
                !workspaceUiState.showTables && !showCreate && !showJoin && restoreDraft == null && !developerLogUiState.visible
        }

    /** Set if the wallet's workers could not start at all. */
    var failure by mutableStateOf<String?>(null)
    /** Set if another tab of this site holds the wallet, so this one did not start it. */
    var openElsewhere by mutableStateOf(false)
    var opened by mutableStateOf(false)
        private set
    var openFailed by mutableStateOf(false)
        private set
    var capabilities by mutableStateOf(RoundtableHostCapabilities(canEditWalletRelays = false))
        private set
    var snapshot by mutableStateOf<RoundtableSnapshot>(RoundtableSnapshot.Opening())
        private set
    var message by mutableStateOf<String?>(null)
        private set
    var showWelcome by mutableStateOf(false)
        private set
    var showCreate by mutableStateOf(false)
        private set
    var showJoin by mutableStateOf(false)
        private set

    /**
     * What the person types into: the host's copy, with the edits it has yet to apply on top
     * ([RoundtablePageRoundTrip]).
     */
    private val roundTrip = RoundtablePageRoundTrip()
    private var typed by mutableStateOf(roundTrip.shown)
    val createForm: RoundtableCreateForm get() = typed.createForm
    val invitationNames: Map<String, String> get() = typed.invitationNames
    val walletUiState: RoundtableWalletUiState get() = typed.walletUiState
    val restoreDraft: RoundtableRestoreDraft? get() = typed.restoreDraft
    val developerLogUiState: RoundtableDeveloperLogUiState get() = typed.developerLog

    var workspaceUiState by mutableStateOf(RoundtableWorkspaceUiState())
        private set
    var walletRelaySavePending by mutableStateOf(false)
        private set
    var invitationSource by mutableStateOf(RoundtableInvitationSource.UNKNOWN)
        private set
    var invitationScannerUiState by mutableStateOf<RoundtableInvitationScannerUiState?>(null)
        private set
    var invitationQrUiState by mutableStateOf<RoundtableInvitationQrUiState?>(null)
        private set
    var recoveryKit by mutableStateOf<RoundtableRecoveryKit?>(null)
        private set
    var settingsSeed by mutableStateOf<RoundtableSettingsSeed?>(null)
        private set

    /**
     * A seat's invitation as the QR codes being shown, and which one is up. The invitation
     * admits whoever holds it: only the drawn codes are kept, and they are blanked when the
     * host says the view has closed.
     */
    var invitationQrFrames by mutableStateOf<List<QrCode>>(emptyList())
        private set
    var invitationQrIndex by mutableStateOf(0)
        private set

    /** Turn the invitation into the QR transport's frames; how many there are, or null if it cannot be drawn. */
    fun showInvitationQr(invitation: ByteArray, transferId: ByteArray): Int? {
        clearInvitationQr()
        val frames = ArrayList<QrCode>()
        try {
            for (text in QrInvitationTransport.encodeV3(invitation, transferId)) frames.add(QrInvitationTransport.encodeQrFrame(text))
        } catch (_: Exception) {
            frames.forEach(QrCode::clear)
            return null
        } finally {
            invitation.fill(0)
            transferId.fill(0)
        }
        invitationQrFrames = frames
        invitationQrIndex = 0
        return frames.size
    }

    /** Show the next code, in turn. */
    fun nextInvitationQrFrame() {
        if (invitationQrFrames.size > 1) invitationQrIndex = (invitationQrIndex + 1) % invitationQrFrames.size
    }

    fun clearInvitationQr() {
        val frames = invitationQrFrames
        invitationQrFrames = emptyList()
        invitationQrIndex = 0
        frames.forEach(QrCode::clear)
    }

    /**
     * The page is sending the host [action]. A typed edit is shown at once, as the host will apply
     * it, so the field it came from draws the new text in the same frame; the host's own copy
     * replaces it once the host has applied the action.
     */
    fun sending(action: RoundtableAction) {
        roundTrip.sending(action)
        typed = roundTrip.shown
    }

    /** A message from the host, applied now or once the host has applied the page's actions. */
    internal var historyAck by mutableStateOf(0L)
        private set

    fun receive(message: RoundtableHostToPage) {
        roundTrip.received(message, ::apply)
        typed = roundTrip.shown
        if (message is RoundtableHostToPage.Applied) historyAck = message.count
    }

    private fun apply(message: RoundtableHostToPage) {
        when (message) {
            // The round trip keeps these: they are what the person types into.
            is RoundtableHostToPage.Applied, is RoundtableHostToPage.CreateForm, is RoundtableHostToPage.InvitationNames,
            is RoundtableHostToPage.WalletState, is RoundtableHostToPage.RestoreDraft, is RoundtableHostToPage.DeveloperLog -> Unit
            is RoundtableHostToPage.Capabilities -> capabilities = message.value
            is RoundtableHostToPage.Opening -> { opened = message.opened; openFailed = message.failed }
            is RoundtableHostToPage.Tables -> { snapshot = message.snapshot; workspaceUiState = message.workspace }
            is RoundtableHostToPage.Message -> this.message = message.value
            is RoundtableHostToPage.Routes -> { showWelcome = message.welcome; showCreate = message.create; showJoin = message.join }

            is RoundtableHostToPage.WalletRelaySavePending -> walletRelaySavePending = message.value
            is RoundtableHostToPage.InvitationSource -> invitationSource = message.value
            is RoundtableHostToPage.InvitationScanner -> {
                invitationScannerUiState = message.value
                // No scanner screen, no camera.
                if (message.value == null) perform(RoundtableHostToPage.StopInvitationScan)
            }
            is RoundtableHostToPage.InvitationQr -> {
                invitationQrUiState = message.value
                // No view, nothing drawn: the codes never outlive the screen that shows them.
                if (message.value == null) clearInvitationQr()
            }
            RoundtableHostToPage.InvitationQrCleared -> clearInvitationQr()
            is RoundtableHostToPage.RecoveryKit -> recoveryKit = message.value
            is RoundtableHostToPage.SettingsSeed -> settingsSeed = message.value
            // What only the page can do: the clipboard, the file chooser, a download, drawing an
            // invitation's QR codes and reading them with the camera (it answers the host from there).
            is RoundtableHostToPage.CopyText, is RoundtableHostToPage.VerifySavedFile, is RoundtableHostToPage.ChooseFile, is RoundtableHostToPage.SaveFile,
            is RoundtableHostToPage.InvitationQrContent, RoundtableHostToPage.ScanInvitation, RoundtableHostToPage.StopInvitationScan -> perform(message)
        }
    }
}
