/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.io.encoding.Base64
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json

// What crosses between the browser's host and its page. In the browser the host (the workspace
// and the view model) runs in the engine's worker and the screens are drawn on the page, so
// what the Android and desktop screens read straight from the view model crosses a worker
// boundary here, as text. Both sides are this app's own code from one build: this is a
// convenience format, not a boundary that anything is trusted across.
//
// The host sends each value the view model publishes when it changes. The page keeps the
// latest of each, draws the same screens from them, and sends back what the person does.
//
// The view model's effects (share this invitation, save the recovery file, open a file) do
// not cross: each is the host's own work, done in the worker as the Android and desktop hosts
// do it. Only the part a page alone can do crosses: showing the file chooser and handing back
// the chosen bytes, offering bytes as a download, the clipboard, drawing an invitation as QR
// codes (the host checks and writes the invitation; the page draws it), and reading one with
// the camera (the page runs the camera and its QR reader and puts the invitation together from
// the codes; the host says what the scanner screen shows and checks the invitation).

/** A file's bytes as base64 text. Written as a list of numbers they take three times the room. */
internal object FileBytes : KSerializer<ByteArray> {
    override val descriptor = PrimitiveSerialDescriptor("org.roundtable.FileBytes", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: ByteArray) = encoder.encodeString(Base64.encode(value))
    override fun deserialize(decoder: Decoder): ByteArray = Base64.decode(decoder.decodeString())
}

/** What a chosen file is for. */
enum class RoundtableFilePurpose { INVITATION, RESTORE }

/** From the host: one published value of the view model, or something the page must do. */
@Serializable
sealed interface RoundtableHostToPage {
    /** What this host can do, as the engine it runs beside reports it. Sent once, first. */
    @Serializable data class Capabilities(val value: RoundtableHostCapabilities) : RoundtableHostToPage
    /** Whether the saved tables are open yet, and whether opening them failed. */
    @Serializable data class Opening(val opened: Boolean, val failed: Boolean) : RoundtableHostToPage
    /**
     * The table on screen and the list of tables, together. The shared screens act on a table
     * (a tap, an invitation's QR codes) only while its entry in the list agrees with what is
     * shown, so the two never arrive apart: a page that drew a frame between them would see a
     * disagreement the host never had.
     */
    @Serializable data class Tables(val snapshot: RoundtableSnapshot, val workspace: RoundtableWorkspaceUiState) : RoundtableHostToPage
    @Serializable data class Message(val value: String?) : RoundtableHostToPage
    @Serializable data class Routes(val welcome: Boolean, val create: Boolean, val join: Boolean) : RoundtableHostToPage
    @Serializable data class CreateForm(val value: RoundtableCreateForm) : RoundtableHostToPage
    @Serializable data class InvitationNames(val value: Map<String, String>) : RoundtableHostToPage
    @Serializable data class WalletState(val value: RoundtableWalletUiState) : RoundtableHostToPage

    @Serializable data class WalletRelaySavePending(val value: Boolean) : RoundtableHostToPage
    @Serializable data class InvitationSource(val value: RoundtableInvitationSource) : RoundtableHostToPage
    @Serializable data class InvitationScanner(val value: RoundtableInvitationScannerUiState?) : RoundtableHostToPage
    @Serializable data class InvitationQr(val value: RoundtableInvitationQrUiState?) : RoundtableHostToPage
    @Serializable data class RestoreDraft(val value: RoundtableRestoreDraft?) : RoundtableHostToPage
    @Serializable data class RecoveryKit(val value: RoundtableRecoveryKit?) : RoundtableHostToPage
    @Serializable data class SettingsSeed(val value: RoundtableSettingsSeed?) : RoundtableHostToPage
    @Serializable data class DeveloperLog(val value: RoundtableDeveloperLogUiState) : RoundtableHostToPage
    /** Put this text on the clipboard. */
    @Serializable data class CopyText(val text: String) : RoundtableHostToPage
    /** Ask the person to choose a file; the page answers with `FileChosen` or `FileChoiceCanceled`. */
    @Serializable data class ChooseFile(val request: Long, val purpose: RoundtableFilePurpose) : RoundtableHostToPage
    /**
     * Show this seat's invitation as QR codes. The page turns it into the QR transport's frames,
     * shows them in turn, and answers with `InvitationQrShown` or `InvitationQrFailed`. The
     * invitation admits whoever holds it: the page keeps only the drawn codes, and only until
     * `InvitationQrCleared`.
     */
    @Serializable class InvitationQrContent(val seatNumber: Int, @Serializable(with = FileBytes::class) val bytes: ByteArray) : RoundtableHostToPage {
        override fun equals(other: Any?) = other is InvitationQrContent && seatNumber == other.seatNumber && bytes.contentEquals(other.bytes)
        override fun hashCode() = 31 * seatNumber + bytes.contentHashCode()
    }
    /** Stop showing an invitation's QR codes and forget them. */
    @Serializable data object InvitationQrCleared : RoundtableHostToPage
    /**
     * Start the camera and read an invitation from QR codes. The page answers with
     * `InvitationScanState` as it goes and `InvitationScanned` when it has the whole invitation.
     */
    @Serializable data object ScanInvitation : RoundtableHostToPage
    @Serializable data class VerifySavedFile(val request: Long) : RoundtableHostToPage
    /** Stop the camera and forget what was read. */
    @Serializable data object StopInvitationScan : RoundtableHostToPage
    /** Offer a file. For a recovery export, the page asks the person to choose their saved copy. */
    @Serializable class SaveFile(
        val name: String,
        @Serializable(with = FileBytes::class) val bytes: ByteArray,
        val recoveryRequest: Long? = null,
        val recoveryTableId: String? = null,
        val recoveryDigest: String? = null,
    ) : RoundtableHostToPage {
        override fun equals(other: Any?) = other is SaveFile && name == other.name &&
            recoveryRequest == other.recoveryRequest && recoveryTableId == other.recoveryTableId &&
            recoveryDigest == other.recoveryDigest && bytes.contentEquals(other.bytes)
        override fun hashCode() = 31 * (31 * name.hashCode() + bytes.contentHashCode()) + recoveryRequest.hashCode()
    }
    /**
     * The host has applied the page's first [count] actions (each `Act`, in the order sent), and
     * sent the values they changed before this ([RoundtablePageRoundTrip]).
     */
    @Serializable data class Applied(val count: Long) : RoundtableHostToPage
}

/** From the page: what the person did, or what the page itself observed. */
@Serializable
sealed interface RoundtablePageToHost {
    @Serializable data class Act(val action: RoundtableAction) : RoundtablePageToHost
    /** Whether a person can see the page. The host works on its tables only while one can. */
    @Serializable data class Visible(val visible: Boolean) : RoundtablePageToHost
    /** The browser returned online after being offline. */
    @Serializable data object NetworkRestored : RoundtablePageToHost
    @Serializable data object ProposalReturnFinished : RoundtablePageToHost
    /** The page opens the native picker during a tap. Page-assigned request IDs are negative
     * so its result cannot complete a host-assigned request, such as recovery verification. */
    @Serializable data class FilePickerOpened(val request: Long, val purpose: RoundtableFilePurpose) : RoundtablePageToHost
    /** The file the person chose for this request. */
    @Serializable class FileChosen(val request: Long, val name: String, @Serializable(with = FileBytes::class) val bytes: ByteArray) : RoundtablePageToHost {
        override fun equals(other: Any?) = other is FileChosen && request == other.request && name == other.name && bytes.contentEquals(other.bytes)
        override fun hashCode() = 31 * (31 * request.hashCode() + name.hashCode()) + bytes.contentHashCode()
    }
    @Serializable data class VerifyDownloadedRecovery(val tableId: String, val digest: String) : RoundtablePageToHost
    /** The person closed the file chooser without choosing. */
    @Serializable data class FileChoiceCanceled(val request: Long) : RoundtablePageToHost
    /** A recovery download could not be offered or its selected file could not be read. */
    @Serializable data class RecoveryFileFailed(val request: Long) : RoundtablePageToHost
    /** A seat's invitation is on screen as QR codes: how many frames it took. */
    @Serializable data class InvitationQrShown(val seatNumber: Int, val frameCount: Int) : RoundtablePageToHost
    /** The page could not draw a seat's invitation as QR codes. */
    @Serializable data class InvitationQrFailed(val seatNumber: Int) : RoundtablePageToHost
    /** Whether this page has a camera to ask for and a QR reader that starts. Until it says so, it has not. */
    @Serializable data class CanScanInvitation(val available: Boolean) : RoundtablePageToHost
    /** Where a scan the host asked for has got to: looking, reading, or why it stopped. */
    @Serializable data class InvitationScanState(val value: RoundtableInvitationScannerUiState) : RoundtablePageToHost
    /** The invitation read from QR codes, whole and matching the digest its frames carried. */
    @Serializable class InvitationScanned(@Serializable(with = FileBytes::class) val bytes: ByteArray) : RoundtablePageToHost {
        override fun equals(other: Any?) = other is InvitationScanned && bytes.contentEquals(other.bytes)
        override fun hashCode() = bytes.contentHashCode()
    }
}

object RoundtablePageWire {
    private val json = Json
    fun encode(message: RoundtableHostToPage): String = json.encodeToString(RoundtableHostToPage.serializer(), message)
    fun decodeFromHost(text: String): RoundtableHostToPage = json.decodeFromString(RoundtableHostToPage.serializer(), text)
    fun encode(message: RoundtablePageToHost): String = json.encodeToString(RoundtablePageToHost.serializer(), message)
    fun decodeFromPage(text: String): RoundtablePageToHost = json.decodeFromString(RoundtablePageToHost.serializer(), text)
}
