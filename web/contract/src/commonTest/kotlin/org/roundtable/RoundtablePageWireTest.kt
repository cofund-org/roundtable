/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.*
import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.descriptors.PolymorphicKind
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.descriptors.SerialKind
import kotlinx.serialization.descriptors.elementDescriptors

/** The messages between the browser's host and its page convert to text and back whole. */
@OptIn(ExperimentalSerializationApi::class)
class RoundtablePageWireTest {
    /**
     * Every type a message can carry has generated conversion code. A type that was not marked
     * for it shows up as open polymorphism (an interface with no known cases) or as a value to be
     * supplied at run time; either would fail only when that value first crossed.
     */
    @Test fun everyReachableTypeConverts() {
        val seen = HashSet<String>()
        val unmarked = ArrayList<String>()
        fun walk(descriptor: SerialDescriptor, path: String) {
            // A sealed type lists its cases under a holder of the "contextual" kind; that holder is
            // the known set, not a value supplied at run time.
            val sealedCases = descriptor.kind == SerialKind.CONTEXTUAL && descriptor.serialName.startsWith("kotlinx.serialization.Sealed<")
            if (descriptor.kind == PolymorphicKind.OPEN || (descriptor.kind == SerialKind.CONTEXTUAL && !sealedCases)) {
                unmarked += "${descriptor.serialName} at $path"
                return
            }
            if (!seen.add(descriptor.serialName + descriptor.isNullable)) return
            descriptor.elementDescriptors.forEachIndexed { index, element ->
                walk(element, "$path/${runCatching { descriptor.getElementName(index) }.getOrDefault(index.toString())}")
            }
        }
        walk(RoundtableHostToPage.serializer().descriptor, "host")
        walk(RoundtablePageToHost.serializer().descriptor, "page")
        assertEquals(emptyList(), unmarked)
        assertTrue(seen.size > 200, "walked only ${seen.size} types")
    }

    private fun returned(message: RoundtableHostToPage) = RoundtablePageWire.decodeFromHost(RoundtablePageWire.encode(message))
    private fun returned(message: RoundtablePageToHost) = RoundtablePageWire.decodeFromPage(RoundtablePageWire.encode(message))

    @Test fun screensComeBackEqual() {
        val seats = listOf(RoundtableMemberSeat(seatNumber = 2, sealPublic = null, publisherPublic = "ab".repeat(32), claimed = true, name = "Ada"))
        val messages = listOf(
            RoundtableHostToPage.Capabilities(RoundtableHostCapabilities(
                canCreateFrost = true, tallyResearchPreview = true, canEditWalletRelays = false)),
            RoundtableHostToPage.Opening(opened = true, failed = false),
            RoundtableHostToPage.Tables(RoundtableSnapshot.Welcome("", true, listOf("wss://relay.example/")), RoundtableWorkspaceUiState()),
            RoundtableHostToPage.Tables(RoundtableSnapshot.CreatorFormation(runtimeNotice = "", threshold = 2, participantCount = 2,
                admittedJoinCount = 1, seats = emptyList(), progressMessage = "Waiting for people to join",
                tableName = "Kitchen fund", mySeatNumber = 1, memberSeats = seats, walletType = RoundtableWalletType.MUSIG2),
                RoundtableWorkspaceUiState(supportsMultipleTables = true)),
            RoundtableHostToPage.Tables(RoundtableSnapshot.Opening(tableName = "Kitchen fund", threshold = 2, participantCount = 3),
                RoundtableWorkspaceUiState(supportsMultipleTables = true)),
            RoundtableHostToPage.Message(null),
            RoundtableHostToPage.Message("The invitation could not be read"),
            RoundtableHostToPage.Routes(welcome = true, create = false, join = true),
            RoundtableHostToPage.CreateForm(RoundtableCreateForm()),
            RoundtableHostToPage.InvitationNames(mapOf("seat-2" to "Ada")),
            RoundtableHostToPage.WalletState(RoundtableWalletUiState()),
            RoundtableHostToPage.InvitationScanner(null),
            RoundtableHostToPage.RestoreDraft(null),
            RoundtableHostToPage.CopyText("bcrt1qexample"),
            RoundtableHostToPage.ChooseFile(7, RoundtableFilePurpose.INVITATION),
            RoundtableHostToPage.SaveFile("kitchen-fund-seat-2.seat", ByteArray(420) { (it * 7).toByte() }),
            RoundtableHostToPage.SaveFile("wallet.table", byteArrayOf(4, 2), recoveryRequest = 9),
            RoundtableHostToPage.InvitationQrContent(2, ByteArray(420) { (it * 5).toByte() }),
            RoundtableHostToPage.InvitationQrCleared,
            RoundtableHostToPage.ScanInvitation,
            RoundtableHostToPage.StopInvitationScan,
        )
        for (message in messages) assertEquals(message, returned(message))
    }

    @Test fun actionsComeBackEqual() {
        val messages = listOf(
            RoundtablePageToHost.Visible(true),
            RoundtablePageToHost.NetworkRestored,
            RoundtablePageToHost.FilePickerOpened(-1, RoundtableFilePurpose.INVITATION),
            RoundtablePageToHost.FilePickerOpened(-2, RoundtableFilePurpose.RESTORE),
            RoundtablePageToHost.FileChosen(7, "kitchen-fund-seat-2.seat", ByteArray(420) { (it * 7).toByte() }),
            RoundtablePageToHost.InvitationQrShown(2, 1),
            RoundtablePageToHost.InvitationQrFailed(2),
            RoundtablePageToHost.CanScanInvitation(true),
            RoundtablePageToHost.InvitationScanState(RoundtableInvitationScannerUiState(RoundtableInvitationScannerPhase.COLLECTING, framesCollected = 1, frameCount = 3)),
            RoundtablePageToHost.InvitationScanned(ByteArray(420) { (it * 3).toByte() }),
            RoundtablePageToHost.FileChoiceCanceled(7),
            RoundtablePageToHost.RecoveryFileFailed(9),
            RoundtablePageToHost.Act(RoundtableAction.StartTable),
            RoundtablePageToHost.Act(RoundtableAction.CreateTable(RoundtableTableDraft("Kitchen fund", RoundtableQuorum.TWO_OF_THREE,
                initialMemberName = "Grace", walletType = RoundtableWalletType.FROST))),
            RoundtablePageToHost.Act(RoundtableAction.AcceptInvitation("cd".repeat(32), "Ada")),
            RoundtablePageToHost.Act(RoundtableAction.ForTable("table-1", RoundtableAction.ApproveFormation("ef".repeat(32)))),
            RoundtablePageToHost.Act(RoundtableAction.PreparePayment("bcrt1qexample", 25_000, 2, "wallet-1")),
            RoundtablePageToHost.Act(RoundtableAction.AcknowledgeProposalClosures(Long.MAX_VALUE)),
        )
        for (message in messages) assertEquals(message, returned(message))
    }
}
