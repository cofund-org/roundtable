/*
 * Adapted from Padawan Wallet concepts under the Apache License 2.0.
 * See THIRD_PARTY_LICENSES.md for source attribution.
 */
package org.roundtable

import kotlinx.serialization.Serializable

enum class WalletTab {
    WALLET,
    /** Compatibility input for old controllers; the application routes it to Wallet. */
    MOTIONS,
    TABLE,
}

/** Process-local child navigation; NONE renders the repository's selected wallet tab. */
enum class RoundtableWalletPage { NONE, SEND, RECEIVE, REVIEW, ACTIVITY }

fun parsePaymentInteger(text: String, maximum: Long): Long? {
    if (text.isEmpty() || text.any { it !in '0'..'9' }) return null
    return text.toLongOrNull()?.takeIf { it in 1..maximum }
}

const val MAX_PAYMENT_SATS = 2_100_000_000_000_000L
const val MAX_PAYMENT_FEE_RATE = 10_000L

/** Exact unsubmitted text, retained across navigation and adaptive layout changes. */
@Serializable data class RoundtableSendDraft(
    val recipient: String = "",
    val amount: String = "",
    val feeRate: String = "2",
    val recoveryParent: String? = null,
)

enum class RoundtableWalletSyncState { NEVER_SYNCED, INCOMPLETE, COMPLETE, NEEDS_RECONCILE }
@Serializable data class RoundtableWalletFreshness(val state: RoundtableWalletSyncState, val completedAtSeconds: ULong?,
    val executionGeneration: ULong?, val networkEpoch: ULong, val revision: ULong) {
    fun stale() = if (state == RoundtableWalletSyncState.COMPLETE) copy(state = RoundtableWalletSyncState.INCOMPLETE) else this
}
enum class RoundtableRecoveryScanPhase { IDLE, RUNNING, COMPLETE, FAILED }
@Serializable data class RoundtableRecoveryScanState(val phase: RoundtableRecoveryScanPhase = RoundtableRecoveryScanPhase.IDLE, val stopGap: Int = 20)

@Serializable data class RoundtableWalletUiState(
    val walletId: String? = null,
    val page: RoundtableWalletPage = RoundtableWalletPage.NONE,
    val sendDraft: RoundtableSendDraft = RoundtableSendDraft(),
    val preparingPayment: Boolean = false,
    /** Public correlation only, for restoring an interrupted form without replaying it. */
    val preparingOperationId: String? = null,
    val preparedOperationId: String? = null,
    val preparationRecoveryPending: Boolean = false,
    val preparationRecoveryUnavailable: Boolean = false,
    val preparationUncertain: Boolean = false,
    /** An interrupted preparation still awaiting review; consumed when opened or the draft changes. */
    val recoveredPreparationId: String? = null,
    val sendError: String? = null,
    val reviewId: String? = null,
    val reviewLoading: Boolean = false,
    /** Read-only facts captured when navigation starts; never a signing capability. */
    val reviewPreview: RoundtableMotionSummary? = null,
    val proposalOperations: Map<String, RoundtableProposalOperation> = emptyMap(),
    val browseProposals: Boolean = false,
    /** Selects the local hidden list; it never changes protocol work selection. */
    val browseDismissedProposals: Boolean = false,
    val proposalRows: List<RoundtableMotionSummary> = emptyList(),
    val proposalAnchorId: String? = null,
    val proposalAnchorIndex: Int = 0,
    val nextProposalCursor: String? = null,
    val previousProposalCursor: String? = null,
    val proposalRowCursors: Map<String, String> = emptyMap(),
    val browserAnchorId: String? = null,
    val browserAnchorCursor: String? = null,
    val proposalQueryRevision: Long = 0,
    val loadingProposals: Boolean = false,
    val proposalPageError: String? = null,
    val commandRecoveryPending: Boolean = false,
    val commandRecoveryUnavailable: Boolean = false,
    /** Exact transaction id for [RoundtableWalletPage.ACTIVITY]; ignored on every other page. */
    val activityId: String? = null,
    val recoveryScan: RoundtableRecoveryScanState = RoundtableRecoveryScanState(),
    val replacementDraft: RoundtableSendDraft? = null,
    val lastReplacementReview: RoundtableReplacementReview? = null,
    val leaveRequest: RoundtableLeaveRequest? = null,
    val lastDecline: RoundtableDeclineNotice? = null,
    /** The observed transaction that opened Activity. Travels with its route across page/worker frames. */
    val openingActivity: RoundtableWalletTransaction? = null,
)

/** Preserve an open, read-only handoff until this exact transaction enters Activity. */
fun RoundtableSnapshot.Wallet.awaitingReviewActivity(ui: RoundtableWalletUiState): Boolean {
    val id = ui.reviewId ?: return false
    if (ui.page != RoundtableWalletPage.REVIEW || ui.walletId != identity.walletId || hasObservedPayment(id)) return false
    if (id in sentAwaitingActivity) return true
    val detail = selectedMotion?.takeIf { it.summary.id == id }
    if (detail?.visible == true || detail?.dismissed == true || detail?.closureReason != null) return false
    val motion = detail?.summary ?: ui.reviewPreview?.takeIf { it.id == id } ?: return false
    return motion.status.phase in setOf(RoundtableMotionPhase.FINALIZING, RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED) ||
        motion.status.tally?.completionKnown == true && motion.status.phase !in setOf(
            RoundtableMotionPhase.CANNOT_COMPLETE, RoundtableMotionPhase.DECLINED_HERE, RoundtableMotionPhase.STOPPED_HERE)
}

@Serializable data class RoundtableDeclineNotice(val motionId: String, val endsPayment: Boolean?)

fun RoundtableMotionDetail.declineEndsPayment(memberCount: Int, threshold: Int): Boolean? {
    val seats = members.map { it.seatNumber }.toSet()
    if (threshold !in 1..memberCount || seats.size != memberCount || members.size != memberCount) return null
    return memberCount - members.count { it.declined } - 1 < threshold
}

@Serializable data class RoundtableLeaveRequest(val requestId: Long, val motionId: String, val incarnation: Long)

@Serializable data class RoundtableProposalOperation(val pending: Boolean = false, val error: String? = null,
    val overlaps: List<RoundtableMotionSummary>? = null, val overlapCursor: String? = null, val overlapsLoading: Boolean = false, val overlapAuthority: String? = null,
    val overlapError: String? = null, val receipt: RoundtableApprovalReceipt? = null, val commandReceipt: RoundtableCommandReceipt? = null,
    val completionUncertain: Boolean = false, val declining: Boolean = false, val recoveryDelayed: Boolean = false)
enum class RoundtableOwnContribution { NONE, PARTIAL, COMPLETE, UNKNOWN }
enum class RoundtableProposalClosureReason {
    DECLINED,
    /** This device stopped working on it; nothing was sent to the others. */
    STOPPED_HERE,
}
@Serializable data class RoundtableProposalMemberDecision(
    val seatNumber: Int, val contribution: RoundtableOwnContribution, val declined: Boolean,
    val preparationReceived: Boolean = false,
)
@Serializable data class RoundtableProposalClosureNotice(
    val sequence: Long, val motionId: String, val amountSats: Long?, val recipient: String?,
    val reason: RoundtableProposalClosureReason, val decliningSeats: List<Int>,
)
@Serializable data class RoundtableProposalNotices(
    val unread: Long = 0, val highWater: Long = 0,
    val details: List<RoundtableProposalClosureNotice> = emptyList(),
)
/** Native aggregates cover this device's visible current collection, independently of loaded pages. */
@Serializable data class RoundtableProposalOverview(
    val totalCurrent: Int, val needsReview: Int, val needsResume: Int, val needsAttention: Int,
    val attention: List<RoundtableMotionSummary>, val revision: Long,
    val backfillPending: Boolean = false, val notices: RoundtableProposalNotices = RoundtableProposalNotices(),
)
data class RoundtableProposalPage(
    val motions: List<RoundtableMotionSummary>, val nextCursor: String?, val revision: Long,
)

enum class RoundtablePageDirection { AFTER, BEFORE }
data class RoundtableProposalWindow(
    val motions: List<RoundtableMotionSummary>, val rowCursors: List<String>,
    val firstCursor: String?, val lastCursor: String?,
    val hasPrevious: Boolean, val hasNext: Boolean, val revision: Long,
) {
    fun validate(): RoundtableProposalWindow = apply {
        check(motions.size <= 64 && motions.size == rowCursors.size)
        check(rowCursors.distinct().size == rowCursors.size && motions.distinctBy { it.id }.size == motions.size)
        check(firstCursor == rowCursors.firstOrNull() && lastCursor == rowCursors.lastOrNull())
    }
}

/** Maximum new admissions in one multi-table profile and network. */
const val ROUNDTABLE_LOADED_TABLE_LIMIT = 5

/** A local reference obtained by checking a recovery file against a retained seat. */
@Serializable data class RoundtableSavedTableFile(
    val tableId: String, val revision: Long, val name: String, val loaded: Boolean,
    val threshold: Int? = null, val members: Int? = null, val walletType: RoundtableWalletType? = null,
    val localSeat: Int? = null,
)

@Serializable sealed interface RoundtableTableMenu {
    @Serializable data object Switch : RoundtableTableMenu
    @Serializable data object Add : RoundtableTableMenu
    @Serializable data object MakeRoom : RoundtableTableMenu
    @Serializable data class Attention(val tableId: String) : RoundtableTableMenu
    @Serializable data class Unload(val tableId: String, val revision: Long) : RoundtableTableMenu
}

/** Presentation of the profile's retained tables; the catalog owns admission. */
@Serializable data class RoundtableWorkspaceUiState(
    val tables: List<RoundtableTableSummary> = emptyList(),
    val selectedTableId: String? = null,
    val showTables: Boolean = false,
    val supportsMultipleTables: Boolean = false,
    val openInvitationContext: String? = null,
    val memberLimit: Int = ROUNDTABLE_LOADED_TABLE_LIMIT,
    val menus: List<RoundtableTableMenu> = emptyList(),
    val entryOrigin: List<RoundtableTableMenu> = emptyList(),
    val menuMessage: String? = null,
    val unloading: Boolean = false,
) {
    val occupiedMemberSlots: Int get() = tables.count { it.occupied }
    val activeMenu: RoundtableTableMenu? get() = menus.lastOrNull() ?: RoundtableTableMenu.Switch.takeIf { showTables }

    fun openMenu(requested: RoundtableTableMenu): RoundtableWorkspaceUiState {
        if (!supportsMultipleTables || unloading) return this
        val next = if (requested == RoundtableTableMenu.Add && occupiedMemberSlots >= memberLimit)
            RoundtableTableMenu.MakeRoom else requested
        if (next is RoundtableTableMenu.Unload && tables.none { it.id == next.tableId && it.loadRevision == next.revision && it.occupied }) return this
        if (next is RoundtableTableMenu.Attention && tables.none { it.id == next.tableId }) return this
        if (next == activeMenu) return this
        val stack = menus.ifEmpty { listOfNotNull(activeMenu) }
        return copy(menus = stack.takeWhile { it != next } + next, menuMessage = null)
    }

    fun closeMenu(): RoundtableWorkspaceUiState {
        if (unloading) return this
        val remaining = menus.dropLast(1)
        return copy(menus = remaining, showTables = showTables && remaining.isNotEmpty(), menuMessage = null)
    }

    /** A selected table's own cancellation is a table screen. An invitation decision owns the screen. */
    fun hasInvitationDecision(snapshot: RoundtableSnapshot): Boolean = when (snapshot) {
        is RoundtableSnapshot.InvitationReview -> true
        is RoundtableSnapshot.Canceled -> openInvitationContext == snapshot.cancellation.contextFingerprint ||
            tables.firstOrNull { it.id == selectedTableId }?.snapshot != snapshot
        else -> false
    }
}

/** Why a Post-quantum device announces a new static key. */
enum class RoundtablePostQuantumNewKey { RESTORE, ROLLBACK, EXHAUSTION }

/**
 * A Post-quantum table's own wallet facts (design §4, §6.8), for display only: no field grants
 * signing. Seats are one-based, as everywhere on the page.
 */
@Serializable data class RoundtablePostQuantum(
    val receivePosition: Int = 0,
    /** The seat whose new key last moved the receive address; null while it is the table's first. */
    val receiveMovedBySeat: Int? = null,
    /** False after a restore, a detected rollback or clone, or exhaustion: signatures are larger. */
    val signsStatefully: Boolean = true,
    val newKey: RoundtablePostQuantumNewKey? = null,
    /** Another installation announced a key for this seat: this one is read-only for the table. */
    val readOnly: Boolean = false,
    /** A rollback or clone was detected: the coins at the old key should move. */
    val sweepWanted: Boolean = false,
    /** Seats whose recovery words may be compromised. */
    val compromisedSeats: List<Int> = emptyList(),
) {
    /** Larger, stateless signatures: explained once on the Members page. */
    val signsStatelessly: Boolean get() = !signsStatefully || newKey != null
}

/** The spending mechanism a founder freezes before invitations. */
enum class RoundtableWalletType {
    SCRIPT_MULTISIG,
    MUSIG2,
    FROST,
    /** Experimental: SHRINCS-only P2MR multisig on Shrincsnet (design §6.1). */
    POST_QUANTUM,
}

/** The quorums the create screen offers, in the design's order. */
enum class RoundtableQuorum(val members: Int, val threshold: Int, val label: String) {
    TWO_OF_TWO(2, 2, "2 of 2"),
    TWO_OF_THREE(3, 2, "2 of 3"),
    THREE_OF_THREE(3, 3, "3 of 3"),
    THREE_OF_FIVE(5, 3, "3 of 5"),
    FIVE_OF_FIVE(5, 5, "5 of 5"),
    ;

    companion object {
        /**
         * The rule a new table starts on: the lowest the create screen offers, for every wallet
         * type (the owner's choice, 25 Nov 2026; the design starts on its middle rule). Choosing
         * another type keeps it, and a table reopened from a canceled one whose rule cannot be
         * read takes it too.
         */
        val DEFAULT = TWO_OF_TWO
        val SCRIPT = listOf(TWO_OF_TWO, TWO_OF_THREE, THREE_OF_FIVE)
        val MUSIG2 = listOf(TWO_OF_TWO, THREE_OF_THREE, FIVE_OF_FIVE)
        val FROST = listOf(TWO_OF_TWO, TWO_OF_THREE, THREE_OF_FIVE)
        val POST_QUANTUM = listOf(TWO_OF_TWO, TWO_OF_THREE, THREE_OF_FIVE)
        fun from(members: Int, threshold: Int): RoundtableQuorum? =
            entries.firstOrNull { it.members == members && it.threshold == threshold }
        fun offered(type: RoundtableWalletType): List<RoundtableQuorum> = when (type) {
            RoundtableWalletType.SCRIPT_MULTISIG -> SCRIPT
            RoundtableWalletType.MUSIG2 -> MUSIG2
            RoundtableWalletType.FROST -> FROST
            RoundtableWalletType.POST_QUANTUM -> POST_QUANTUM
        }
        fun coerce(type: RoundtableWalletType, current: RoundtableQuorum): RoundtableQuorum {
            val options = offered(type)
            if (current in options) return current
            return options.firstOrNull { it.members == current.members } ?: options.first()
        }
    }
}

/** Every FROST signing group includes the member who proposed the payment, who signs first. */
fun frostSigningRule(threshold: Int, participantCount: Int): String = when {
    threshold == participantCount && participantCount == 2 -> "Both members must sign every payment together"
    threshold == participantCount -> "All $participantCount members must sign every payment together"
    else -> {
        val others = if (threshold == 2) "one other member" else "${threshold - 1} other members"
        "The proposer signs first. Each payment needs $others from its signing group."
    }
}

/**
 * What a founder has chosen, before anything is created.
 *
 * The name is mandatory: it is committed to by the formation context every
 * member approves, and it reaches each invitee inside the invitation, so it
 * has to exist before the first invitation is minted.
 */
@Serializable data class RoundtableTableDraft(
    val name: String,
    val quorum: RoundtableQuorum = RoundtableQuorum.DEFAULT,
    val initialMemberName: String? = null,

    val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
) {
    val members: Int get() = quorum.members
    val threshold: Int get() = quorum.threshold
}

/** Why a typed table name cannot be used. Mirrors the native rules exactly. */
enum class RoundtableTableNameProblem {
    EMPTY,
    TOO_LONG,
    UNTRIMMED,
    UNPRINTABLE,
}

/** The longest name the native context will accept, in UTF-8 bytes. */
const val MAX_TABLE_NAME_BYTES = 64

fun tableNameProblem(name: String): RoundtableTableNameProblem? = when {
    name.isEmpty() -> RoundtableTableNameProblem.EMPTY
    name.trim() != name -> RoundtableTableNameProblem.UNTRIMMED
    name.encodeToByteArray().size > MAX_TABLE_NAME_BYTES -> RoundtableTableNameProblem.TOO_LONG
    name.any(::isUnsafeNameCharacter) -> RoundtableTableNameProblem.UNPRINTABLE
    else -> null
}

private fun isUnsafeNameCharacter(character: Char): Boolean = character.isISOControl() ||
    character in "\u2028\u2029\u061c\u200e\u200f" || character in '\u202a'..'\u202e' || character in '\u2066'..'\u2069'

fun initialMemberNameProblem(name: String?): RoundtableTableNameProblem? = name?.let(::tableNameProblem)

/** An explicitly omitted form value; invisible control characters are still invalid input. */
fun optionalInitialMemberName(input: String?): String? = input?.takeUnless { value ->
    value.all { it.isWhitespace() && !isUnsafeNameCharacter(it) }
}

/** Unsubmitted form state belongs to the shared application, not a particular frame. */
@Serializable data class RoundtableCreateForm(
    val draft: RoundtableTableDraft = RoundtableTableDraft(""),
    val attempted: Boolean = false,
    val saving: Boolean = false,
) {
    fun edited(next: RoundtableTableDraft) = copy(draft = next)
    fun submitted() = copy(attempted = true)
    val canCreate: Boolean get() = !saving && tableNameProblem(draft.name) == null &&
        initialMemberNameProblem(optionalInitialMemberName(draft.initialMemberName)) == null
}

/** Host-owned restore draft; words and the archive file never enter a protocol snapshot. */
@Serializable data class RoundtableRestoreDraft(
    val fileName: String? = null,
    val fileMeta: String? = null,
    val words: String = "",
    val attempted: Boolean = false,
    val saving: Boolean = false,
    val savedTable: RoundtableSavedTableFile? = null,
    val identifyingFile: Boolean = false,
) {
    val wordList: List<String>
        get() = words.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
    val wordCount: Int get() = wordList.size
    val hasFile: Boolean get() = fileName != null
    val canRestore: Boolean get() = !saving && !identifyingFile && hasFile && (savedTable != null || wordCount == 12 || wordCount == 24)

}

/** Host-owned formed-table kit; words and the descriptor never enter a protocol snapshot. */
@Serializable data class RoundtableRecoveryKit(
    val tableId: String? = null,
    val tableName: String,
    val fileName: String,
    val threshold: Int,
    val participantCount: Int,

    val words: List<String> = emptyList(),
    val revealed: Boolean = false,
    val wordsConfirmed: Boolean = false,
    val fileSaved: Boolean = false,
    val saving: Boolean = false,
    val descriptorCopied: Boolean = false,
    val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
    val frostBackupState: RoundtableFrostBackupState = RoundtableFrostBackupState.REQUIRED,
    val frostActivated: Boolean = false,
) {
    /** Backup is voluntary. Only FROST waits, for its recovery data to be checked on this device. */
    val canOpenWallet: Boolean get() = !saving &&
        (walletType != RoundtableWalletType.FROST || (frostBackupState == RoundtableFrostBackupState.VERIFIED && frostActivated))
    val formedLine: String
        get() = if (walletType == RoundtableWalletType.FROST)
            "FROST · ${frostSigningRule(threshold, participantCount)}."
        else "$participantCount keys, $threshold needed to spend. Every member holds their own."
    val keyStepNote: String
        get() = if (walletType == RoundtableWalletType.FROST) {
            "Your recovery phrase restores this device’s key share when paired with the table file."
        } else {
            "Twelve words. This device holds one of the $participantCount keys."
        }
}

fun tableSlug(tableName: String): String =
    tableName.lowercase().replace(Regex("[^a-z0-9]+"), "-").trim('-').ifEmpty { "table" }

/** A Post-quantum table's watch-only export: no seat, since every member's file is the same. */
fun watchOnlyFileName(tableName: String): String = "${tableSlug(tableName)}-watch-only.watch"

fun recoveryArchiveFileName(tableName: String, seatNumber: Int? = null, walletType: RoundtableWalletType? = null): String {
    if (walletType == RoundtableWalletType.FROST) return "${tableSlug(tableName)}.table"
    val seat = seatNumber?.takeIf { it > 0 }?.let { "-seat-$it" }.orEmpty()
    return "${tableSlug(tableName)}$seat.table"
}

fun invitationShareFileName(tableName: String?, seatNumber: Int): String {
    if (tableName == null) return "seat-$seatNumber.seat"
    return "${tableSlug(tableName)}-seat-$seatNumber.seat"
}

/** Host-owned settings phrase reveal. Cleared when the overlay closes. */
@Serializable data class RoundtableSettingsSeed(
    val words: List<String>,
    val revealed: Boolean = false,
)

@Serializable data class RoundtableMemberSeat(
    val seatNumber: Int,
    val sealPublic: String? = null,
    val publisherPublic: String? = null,
    val claimed: Boolean = false,
    val name: String? = null,
    val nameConflict: Boolean = false,
    val bitcoinKey: RoundtableMemberBitcoinKey? = null,
) {
    val label: String get() = name.takeUnless { nameConflict } ?: sealPublic?.shortPublicKey() ?: "Seat $seatNumber"
    fun labelFor(localSeat: Int?): String = if (seatNumber == localSeat) "$label · You" else label
}

/** Public material from the exact reviewed Bitcoin configuration, in original seat order. */
@Serializable sealed interface RoundtableMemberBitcoinKey {
    val candidateId: String
    @Serializable data class Hd(
        override val candidateId: String,
        val publicKey: String,
        val extendedPublicKey: String,
        val masterFingerprint: String,
        val derivationPath: String,
    ) : RoundtableMemberBitcoinKey
    @Serializable data class Frost(override val candidateId: String, val publicShare: String, val groupPublicKey: String) : RoundtableMemberBitcoinKey
    /** A Post-quantum seat: the device id its static key belongs to and its SHRINCS key fingerprints. */
    @Serializable data class PostQuantum(
        override val candidateId: String,
        val deviceId: String,
        val staticKeyFingerprint: String,
        val identityKeyFingerprint: String,
    ) : RoundtableMemberBitcoinKey
}

fun String.shortPublicKey(): String = if (length > 20) "${take(10)}…${takeLast(6)}" else this

enum class RoundtableParticipantRole {
    FOUNDER,
    INVITEE,
}

enum class InvitationSeatStatus {
    READY_TO_SHARE,
    SHARE_SHEET_OPENED,
    CLAIM_STATUS_UNKNOWN,
    CLAIMED,
    NO_LONGER_AVAILABLE,
}

@Serializable data class InvitationSeatSnapshot(
    val seatNumber: Int,
    val status: InvitationSeatStatus,
    val member: RoundtableMemberSeat? = null,
)

enum class RoundtableMotionDirection {
    PROPOSED_BY_YOU,
    PROPOSED_BY_ANOTHER_MEMBER,
}

enum class RoundtableMotionPhase {
    UNKNOWN,
    REVIEW_REQUIRED,
    APPROVED,
    SIGNING,
    WAITING_FOR_OTHERS,
    FINALIZING,
    BROADCAST,
    CONFIRMED,
    CANNOT_COMPLETE,
    /** This device stopped working on it; the others may still finish it. */
    STOPPED_HERE,
    DECLINED_HERE,
}

enum class RoundtableMotionFailure {
    COMPETING_MOTION,
    INPUT_ALREADY_SPENT,
    INVALID_MOTION,
    SIGNING_NEEDS_RECONCILIATION,
}

@Serializable data class RoundtableMusig2Status(
    val state: String, val approved: Boolean, val prepared: Boolean, val signatureSaved: Boolean,
    val signatureQueued: Boolean, val signatureAccepted: Boolean,
)

/** FROST progress from saved approval, verified signatures and observed delivery. */
@Serializable data class RoundtableFrostStatus(
    val state: String,
    val approved: Boolean, val prepared: Boolean, val signatureSaved: Boolean,
    val signatureQueued: Boolean, val signatureAccepted: Boolean,
    /** Not a count: native reports the threshold once the signed proposal is here, and 0 before. */
    val commitmentsReceived: Int, val signaturesReceived: Int,
)

@Serializable data class RoundtableMotionStatus(
    val phase: RoundtableMotionPhase,
    val signedByThisDevice: Boolean,
    val signaturesCollected: Int,
    val signaturesRequired: Int,
    val transactionId: String?,
    val confirmations: Int,
    val failure: RoundtableMotionFailure?,
    /**
     * Not a count of members. On MuSig2 and FROST tables native reports the threshold here once
     * this device holds the proposer's signed proposal, and 0 before. Screens show only whether it
     * arrived (`signedProposalReceived`), never "n of m".
     */
    val nonceCollected: Int = 0,
    /** The threshold. Hosts differ on whether script tables set it, so it never means MuSig2 or FROST. */
    val nonceRequired: Int = 0,
    val musig2: RoundtableMusig2Status? = null,
    val frost: RoundtableFrostStatus? = null,
    val tally: RoundtableTallyStatus? = null,
)

@Serializable data class RoundtableMotionSummary(
    /** Lowercase hex encoding of Rust's public 32-byte Motion identifier. */
    val id: String,
    val direction: RoundtableMotionDirection,
    val recipientAddress: String,
    val amountSats: Long,
    val feeSats: Long,
    val status: RoundtableMotionStatus,
    /** False when payment facts are unsupported or await authenticated chain evidence. */
    val paymentDetailsAvailable: Boolean,
    /** True only while the repository retains Rust's exact unconstructible review handle. */
    val canApproveAndSign: Boolean,
    /** Public digest preserves native header identity without exposing protocol content. */
    val headerSha256: String? = null,
    /** Passive native eligibility; unlike canApproveAndSign these require no cached review. */
    val needsReview: Boolean = canApproveAndSign,
    val needsResume: Boolean = false,
    val incarnation: Long = 0,
    val isPrivateDraft: Boolean = false,
    val proposerSeat: Int? = null,
    /** Verified payment activity arrived after this proposal was hidden locally. */
    val dismissedNewActivity: Boolean = false,
    /** Read-only transaction inspection facts; these never grant signing authority. */
    val inspectionFacts: RoundtableMotionReviewFacts? = null,
    val selfTransferSats: Long? = null,
    val unresolvedCommand: Boolean = false,
    val localDelivery: RoundtablePaymentDelivery? = null,
) {
    val isSelfTransfer get() = paymentDetailsAvailable && amountSats == 0L
    val destinationSats get() = if (isSelfTransfer) selfTransferSats else amountSats
}

@Serializable data class RoundtableMotionReviewFacts(
    val totalInputSats: Long,
    val changeSats: Long,
    val maximumFinalizedVbytes: Long,
    val maximumFeeRateSatsPerKwu: Long,
    val explicitlyRbf: Boolean,
    val absoluteLockTime: Long,
)

enum class RoundtableBroadcastResult { PENDING, ACCEPTED, REJECTED, UNKNOWN }
enum class RoundtableBroadcastRejectReason { NON_FINAL, FEE_POLICY, INPUTS_UNAVAILABLE, OTHER }

/** Only the latest node attempt; it never proves an earlier attempt was unsent. */
@Serializable data class RoundtableBroadcastAttempt(
    val attemptedAt: Long?,
    val result: RoundtableBroadcastResult,
    val reason: RoundtableBroadcastRejectReason? = null,
    val priorPossiblySent: Boolean = false,
)

/** A formed member's authenticated note; it cannot change payment approval. */
@Serializable data class RoundtableProposalComment(
    val seat: Int,
    val text: String,
)

@Serializable data class RoundtableMotionDetail(
    val summary: RoundtableMotionSummary,
    val review: RoundtableMotionReviewFacts?,
    val incarnation: Long = summary.incarnation,
    val lifecycleGeneration: Long = 0,
    val authorityFingerprint: String? = null,
    val members: List<RoundtableProposalMemberDecision> = emptyList(),
    val canDecline: Boolean = false,
    val canDiscard: Boolean = false,
    val canResume: Boolean = false,
    val visible: Boolean = true,
    val pauseGeneration: Long = 0,
    val overlapCount: Int = 0,
    val overlapFingerprint: String? = null,
    val overlaps: List<RoundtableMotionSummary> = emptyList(),
    /** Native observations of this device's exact messages; never signing authority. */
    val delivery: RoundtablePaymentDelivery? = null,
    val closureReason: RoundtableProposalClosureReason? = null,
    val reviewChanged: Boolean = false,
    val lastBroadcastAttempt: RoundtableBroadcastAttempt? = null,
    /** Local presentation preference; it never changes transaction authority. */
    val dismissed: Boolean = false,
    val dismissedNewActivity: Boolean = false,
    val comments: List<RoundtableProposalComment> = emptyList(),
    /** Native permission to stop this device's work on a payment nobody finished. */
    val canStopWork: Boolean = false,
)

@Serializable sealed interface RoundtableApprovalProof {
    @Serializable data class Legacy(
        val motionCommitment: String,
        val stageBindingCommitment: String,
        val activationBindingCommitment: String,
        val observedStaged: Boolean,
        val observedActive: Boolean,
    ) : RoundtableApprovalProof
    @Serializable data class Member(val signed: Boolean, val persisted: Boolean) : RoundtableApprovalProof
}

/** The committed outcome is independent from a later display refresh. */
@Serializable data class RoundtableApprovalReceipt(
    val motionId: String,
    val proof: RoundtableApprovalProof,
    val refreshPending: Boolean = false,
)

enum class RoundtableCommandStatus { NOT_INVOKED, COMPLETED, NEEDS_RECONCILE, DECLINE_NOT_SAVED, APPROVAL_NOT_SAVED }
enum class RoundtableCommandInvocation { NOT_STARTED, MAY_HAVE_STARTED, COMPLETED }
@Serializable data class RoundtableCommandReceipt(
    val operationId: String,
    val motionId: String,
    val status: RoundtableCommandStatus,
    val approval: RoundtableApprovalReceipt? = null,
    val refreshPending: Boolean = false,
    val invocation: RoundtableCommandInvocation = when (status) {
        RoundtableCommandStatus.NOT_INVOKED -> RoundtableCommandInvocation.NOT_STARTED
        RoundtableCommandStatus.COMPLETED -> RoundtableCommandInvocation.COMPLETED
        RoundtableCommandStatus.APPROVAL_NOT_SAVED, RoundtableCommandStatus.DECLINE_NOT_SAVED, RoundtableCommandStatus.NEEDS_RECONCILE -> RoundtableCommandInvocation.MAY_HAVE_STARTED
    },
    val failure: RoundtableCommandFailure? = null,
    val declining: Boolean = false,
    val approving: Boolean = false,
)

@Serializable sealed interface RoundtableFormationProof {
    @Serializable data class Legacy(val certificateCommitment: String, val manifestCommitment: String) : RoundtableFormationProof
    @Serializable data class Member(val draftCommitment: String) : RoundtableFormationProof
}

/** Public wallet identity, with the actual protocol's formation proof. */
@Serializable data class RoundtableWalletIdentity(
    val walletId: String,
    val externalDescriptorChecksum: String,
    val internalDescriptorChecksum: String,
    val proof: RoundtableFormationProof,
)

enum class RoundtableBackendHealth { NOT_CONFIGURED, UNKNOWN, READY, UNAVAILABLE }

enum class RoundtableInvitationLocalDecision { UNDECIDED, ACCEPTED, REJECTED }
enum class RoundtableInvitationReviewStatus { NOT_STARTED, CHECKING, NO_REJECTION_OBSERVED, INCOMPLETE, UNAVAILABLE, PAUSED, FAILED, CANCELED, CLOSED }
enum class RoundtableInvitationCheckReason { NONE, DEADLINE, HISTORY_PENDING, NETWORK_UNAVAILABLE, EXECUTION_PAUSED, LOCAL_LIMITED, OBSERVATION_FAILED, REOPEN_REQUIRED }
@Serializable data class RoundtableInvitationCheck(
    val episodeId: ULong? = null,
    val requestedAtSeconds: Long? = null,
    val remainingMillis: Long = 0,
    val lastCompletedAtSeconds: Long? = null,
    val reason: RoundtableInvitationCheckReason = RoundtableInvitationCheckReason.NONE,
)

/**
 * Application-host features, not protocol facts.
 *
 * Both default off so a host has to opt in only after its secure display/camera adapter is ready.
 * In particular the Apple host, which currently has neither adapter, gets no inert QR controls.
 */
@Serializable data class RoundtableHostCapabilities(
    val canDisplayInvitationQr: Boolean = false,
    val canScanInvitationQr: Boolean = false,
    /** Native capability, never inferred from design fixtures or wallet type. */
    val canCreateFrost: Boolean = false,
    /** Post-quantum tables form only on Shrincsnet, and on regtest for tests (design §6.2). */
    val canCreatePostQuantum: Boolean = false,
    /** Host has an app-level persistent journal reader, independent of wallet sessions. */
    val canInspectDeveloperLog: Boolean = false,
    /** Actual native build capability; applies to setup and every payment review. */
    val tallyResearchPreview: Boolean = false,
    /** Whether new tables can use a relay list chosen in the app. */
    val canEditWalletRelays: Boolean = true,
)

/** How this process obtained the attachment currently under review. Never enters [RoundtableInvitationFacts]. */
enum class RoundtableInvitationSource { FILE, QR, UNKNOWN }

/** Nonsecret host progress for the camera route. Camera frames and decoded bytes stay host-owned. */
enum class RoundtableInvitationScannerPhase {
    STARTING,
    SCANNING,
    COLLECTING,
    CHECKING,
    PERMISSION_DENIED,
    UNAVAILABLE,
    INVALID,
    TIMED_OUT,
}

@Serializable data class RoundtableInvitationScannerUiState(
    val phase: RoundtableInvitationScannerPhase = RoundtableInvitationScannerPhase.STARTING,
    val framesCollected: Int = 0,
    val frameCount: Int? = null,
) {
    init {
        require(framesCollected >= 0) { "framesCollected must not be negative" }
        require(frameCount == null || frameCount > 0) { "frameCount must be positive" }
        require(frameCount == null || framesCollected <= frameCount) { "framesCollected exceeds frameCount" }
    }
}

/** Nonsecret progress for a founder QR overlay. The actual rendered frame is a short-lived host slot. */
enum class RoundtableInvitationQrPhase { PREPARING, READY, UNAVAILABLE }

@Serializable data class RoundtableInvitationQrUiState(
    val seatNumber: Int,
    val phase: RoundtableInvitationQrPhase = RoundtableInvitationQrPhase.PREPARING,
    /** Zero-based index of the frame currently displayed. */
    val frameIndex: Int = 0,
    val frameCount: Int = 0,
    /** A local handoff marker only; it is not evidence that another person received the invitation. */
    val locallyMarkedShared: Boolean = false,
) {
    init {
        require(seatNumber > 0) { "seatNumber must be positive" }
        require(frameIndex >= 0) { "frameIndex must not be negative" }
        require(frameCount >= 0) { "frameCount must not be negative" }
        require(frameCount == 0 || frameIndex < frameCount) { "frameIndex exceeds frameCount" }
    }
}

/** Protocol evidence and Android execution permission are deliberately independent. */
@Serializable data class RoundtableExecution(
    val relayActive: Boolean = false,
    val serviceEligible: Boolean = false,
    val serviceDeadlineUnix: Long? = null,
    val nextWakeUnix: Long? = null,
    val retryAvailable: Boolean = false,
) {
    fun combined(other: RoundtableExecution) = RoundtableExecution(
        relayActive = relayActive || other.relayActive,
        serviceEligible = serviceEligible || other.serviceEligible,
        serviceDeadlineUnix = when {
            serviceEligible && serviceDeadlineUnix == null || other.serviceEligible && other.serviceDeadlineUnix == null -> null
            else -> listOfNotNull(serviceDeadlineUnix.takeIf { serviceEligible }, other.serviceDeadlineUnix.takeIf { other.serviceEligible }).maxOrNull()
        },
        nextWakeUnix = listOfNotNull(nextWakeUnix, other.nextWakeUnix).minOrNull(),
        retryAvailable = retryAvailable || other.retryAvailable,
    )
}

enum class RoundtableFormationStage {
    WAITING_PARTICIPANTS, WAITING_APPROVALS, CERTIFIED_HANDOFF, READY, STOPPED, CANCELED,
}

enum class RoundtableFormationFailure { SEAT_CONFLICT, CONFLICTING_DRAFT, FOREIGN_APPROVAL, UNSUPPORTED_SIZE, WALLET_ALREADY_PRESENT }
/**
 * Why the candidate cannot be operated by this seat, when it cannot. Set while the candidate stands
 * unadmitted and after a refusal; absent once this seat has admitted it, and absent for a failure of
 * any other kind. Derived locally on each side and carried by no peer message.
 */
enum class RoundtableFormationIncompatibility {
    POLICY_CHOICE, OWN_KEY_MISMATCH, CHAIN, UNSUPPORTED_POLICY, SCRIPT_MISMATCH,
}
enum class RoundtableDeliveryPhase { COLLECTING, FINALIZING, STOPPED }
enum class RoundtableLocalReceiptStatus { RECORDED, PENDING, AUTHORITY_UNAVAILABLE }
@Serializable data class RoundtableLocalReceipt(val seatNumber: Int, val status: RoundtableLocalReceiptStatus)
@Serializable data class RoundtableDeliveryProgress(
    val phase: RoundtableDeliveryPhase,
    val received: Int,
    val total: Int,
    val localReceipts: List<RoundtableLocalReceipt> = emptyList(),
) {
    val complete: Boolean get() = total > 0 && received == total
}

enum class RoundtableFrostFormationStage {
    WAITING_MEMBERS, AGREEING_SETUP, KEY_CONTRIBUTIONS, KEY_CONFIRMATIONS, VERIFYING_RECOVERY,
    REVIEW_WALLET, FINAL_AGREEMENT, RECOVERY_REQUIRED, READY, STOPPED,
}
enum class RoundtableFrostBackupState { REQUIRED, EXPORTING, VERIFYING, VERIFIED, FAILED }

/** Each field is native-verified evidence; publication or a timer never completes a step. */
@Serializable data class RoundtableFrostFormationProgress(
    val stage: RoundtableFrostFormationStage,
    val setupAgreed: Boolean,
    val keyContributions: Int?,
    val keyConfirmations: Int?,
    val recoveryVerified: Boolean,
    val recoveryAcknowledgments: Int?,
    val backupState: RoundtableFrostBackupState,
    val activated: Boolean,
    val setupFingerprint: String? = null,
    val parametersFingerprint: String? = null,
    /** Blocks removing this installation while recovery is retained; normal during active DKG, not a stop signal. */
    val retirementBlocked: Boolean = false,
)

/** Counts describe verified local evidence. An unseen invitation is not a remote refusal. */
@Serializable data class RoundtableFormationProgress(
    val stage: RoundtableFormationStage,
    val claimedSeats: Int,
    val completeRoster: Boolean,
    val approvals: Int?,
    val ownJoinSaved: Boolean,
    val ownApprovalSaved: Boolean,
    val participantCount: Int,
    val candidateId: String? = null,
    val canApprove: Boolean = false,
    val canReject: Boolean = false,
    val policySummary: String? = null,
    val localPublicationPending: Boolean = false,
    val failure: RoundtableFormationFailure? = null,
    val incompatibility: RoundtableFormationIncompatibility? = null,
    val replayEvidenceComplete: Boolean = false,
    val delivery: RoundtableDeliveryProgress? = null,
    val frost: RoundtableFrostFormationProgress? = null,
    /** A Post-quantum seat still generating its own keys on this device. */
    val postQuantumKeysPending: Boolean = false,
)

/** Public, native-validated facts. These never contain the invitation or a signing capability. */
@Serializable data class RoundtableInvitationFacts(
    val reviewId: String,
    val tableFingerprint: String,
    val network: String,
    val seatNumber: Int,
    val threshold: Int,
    val participantCount: Int,
    val formationRelayUrls: List<String>,
    val walletRelayUrls: List<String>,
    val founderPublic: String,
    val localDecision: RoundtableInvitationLocalDecision,
    val status: RoundtableInvitationReviewStatus,
    val tableName: String = "Table",
    val founderName: String? = null,
    val initialMemberName: String? = null,
    val attachmentDigest: String = "",
    val localPublic: String? = null,
    val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
    val check: RoundtableInvitationCheck = RoundtableInvitationCheck(),
) {
    val requiresReopen: Boolean get() = status == RoundtableInvitationReviewStatus.FAILED &&
        check.reason == RoundtableInvitationCheckReason.REOPEN_REQUIRED
    /** reviewId is only a stale-action guard; reopening the same attachment preserves its draft. */
    val draftKey: String get() = "$tableFingerprint:$seatNumber:$attachmentDigest"
}

@Serializable data class RoundtableCancellation(
    val contextFingerprint: String,
    val network: String,
    val rejectingSeat: Int?,
    val localRejection: Boolean,
    val memberPresent: Boolean,
    val certified: Boolean = false,
    val delivery: RoundtableDeliveryProgress? = null,
    val tableName: String = "Table canceled",
    val threshold: Int? = null,
    val participantCount: Int? = null,
    val initialMemberName: String? = null,
)

@Serializable data class RoundtableInvitationNotification(
    val pendingCount: Int = 0,
    val relayCount: Int = 0,
    val acknowledgedRelayCount: Int = 0,
    val retryAtSeconds: Long? = null,
    val paused: Boolean = false,
    val runnable: Boolean = false,
    val execution: RoundtableExecution = RoundtableExecution(),
    /** Per-context only; aggregate notification work must never sum participant counts. */
    val delivery: RoundtableDeliveryProgress? = null,
)

/** Only automatically retryable duties retain Android execution authority. */
@Serializable data class RoundtablePendingWork(
    val formation: Boolean = false,
    val publication: Boolean = false,
    val broadcast: Boolean = false,
    val retryAtSeconds: Long? = null,
    /** Null is the explicit legacy adapter; current native snapshots always supply this. */
    val execution: RoundtableExecution? = null,
) {
    val requiresExecution: Boolean get() = execution?.serviceEligible ?: (formation || publication || broadcast)
}

@Serializable sealed interface RoundtableSnapshot {
    val runtimeNotice: String
    val pendingWork: RoundtablePendingWork
    /** Independent retained invitation duties, before aggregation with the active member. */
    val notificationWork: RoundtableInvitationNotification get() = RoundtableInvitationNotification()

    /** Opening grants no user actions. Retained facts are display-only; an existing
     * native member may still be completing its original local store opening. */
    @Serializable data class Opening(
        val waiting: Boolean = true,
        val tableName: String? = null,
        val threshold: Int? = null,
        val participantCount: Int? = null,
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        val recoveryStatusUnreadable: Boolean = false,
    ) : RoundtableSnapshot {
        override val runtimeNotice: String get() = ""
        // A separate retained invitation duty does not grant member authority.
        override val pendingWork get() = RoundtablePendingWork(publication = notificationWork.runnable,
            retryAtSeconds = notificationWork.retryAtSeconds, execution = notificationWork.execution)
    }

    /** A saved acceptance is being reconciled. This never grants member execution. */
    @Serializable data class SetupPending(
        val context: RoundtableSetupContext,
        val phase: RoundtableSetupPendingPhase = RoundtableSetupPendingPhase.CHECKING,
    ) : RoundtableSnapshot {
        override val runtimeNotice: String get() = ""
        override val pendingWork = RoundtablePendingWork()
    }

    @Serializable data class Unavailable(
        val reason: RoundtableUnavailableReason,
        val retryAvailable: Boolean = true,
        val tableName: String? = null,
    ) : RoundtableSnapshot {
        override val runtimeNotice: String get() = reason.message
        override val pendingWork = RoundtablePendingWork()
    }

    @Serializable data class Welcome(
        override val runtimeNotice: String,
        val invitationImportAvailable: Boolean,
        /** Editable only before creation. Null means this implementation does not support the editor. */
        val walletRelayUrls: List<String>? = null,
        val canceledAttempts: List<RoundtableCancellation> = emptyList(),
        val notification: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        /** Creation is a separate action after retiring a canceled attempt into fresh custody. */
        val freshSetupReady: Boolean = canceledAttempts.isEmpty(),
        /** An explicitly dismissed/current canceled context; null requires choosing its details. */
        val setupCancellationContext: String? = canceledAttempts.singleOrNull()?.contextFingerprint,
    ) : RoundtableSnapshot

    @Serializable data class InvitationReview(
        override val runtimeNotice: String,
        val facts: RoundtableInvitationFacts,
        val saving: Boolean = false,
        val acceptAvailable: Boolean = true,
        val decisionsAvailable: Boolean = true,
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
    ) : RoundtableSnapshot

    @Serializable data class Canceled(
        override val runtimeNotice: String,
        val cancellation: RoundtableCancellation,
        val notification: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        val canStartNewTable: Boolean,
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
    ) : RoundtableSnapshot

    @Serializable data class CreatorFormation(
        override val runtimeNotice: String,
        val threshold: Int,
        val participantCount: Int,
        /** Locally verified invitation claims, excluding the founder. */
        val admittedJoinCount: Int,
        val seats: List<InvitationSeatSnapshot>,
        val progressMessage: String,
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(formation = true),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        /** Null preserves the older desktop protocol's conservative presentation. */
        val progress: RoundtableFormationProgress? = null,
        val tableName: String = "$threshold-of-$participantCount table",
        val mySeatNumber: Int? = null,
        val memberSeats: List<RoundtableMemberSeat> = emptyList(),
        val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
    ) : RoundtableSnapshot

    @Serializable data class Joining(
        override val runtimeNotice: String,
        val progressMessage: String,
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(formation = true),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        val progress: RoundtableFormationProgress? = null,
        val tableName: String = "Joining table",
        val threshold: Int? = null,
        val mySeatNumber: Int? = null,
        val memberSeats: List<RoundtableMemberSeat> = emptyList(),
        val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
    ) : RoundtableSnapshot

    @Serializable data class FormationFailed(
        override val runtimeNotice: String,
        val progress: RoundtableFormationProgress,
        override val pendingWork: RoundtablePendingWork = RoundtablePendingWork(),
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        val tableName: String = "Table could not form",
        val threshold: Int? = null,
        val mySeatNumber: Int? = null,
        val memberSeats: List<RoundtableMemberSeat> = emptyList(),
    ) : RoundtableSnapshot

    @Serializable data class Wallet(
        override val runtimeNotice: String,
        val role: RoundtableParticipantRole,
        val selectedTab: WalletTab,
        val threshold: Int,
        val participantCount: Int,
        val confirmedBalanceSats: Long,
        val pendingBalanceSats: Long,
        val receiveAddress: String,
        val identity: RoundtableWalletIdentity,
        val motions: List<RoundtableMotionSummary> = emptyList(),
        /** V3 always supplies wallet history, including an empty list. Null is the legacy provider. */
        val transactions: List<RoundtableWalletTransaction>? = null,
        val selectedMotion: RoundtableMotionDetail? = null,
        val statusMessage: String? = null,
        val backendHealth: RoundtableBackendHealth = RoundtableBackendHealth.UNKNOWN,
        val walletUpdatesUnavailable: Boolean = false,
        val walletFreshness: RoundtableWalletFreshness? = null,
        val publicationRefused: Boolean = false,
        /** Legacy protocol work remains derived from its explicit driver phases. */
        val nativePendingWork: RoundtablePendingWork? = null,
        override val notificationWork: RoundtableInvitationNotification = RoundtableInvitationNotification(),
        val formationProgress: RoundtableFormationProgress? = null,
        val tableName: String = "$threshold-of-$participantCount table",
        val mySeatNumber: Int? = null,
        val memberSeats: List<RoundtableMemberSeat> = emptyList(),
        val proposalOverview: RoundtableProposalOverview? = null,
        val walletType: RoundtableWalletType = RoundtableWalletType.SCRIPT_MULTISIG,
        /** Displayed facts are retained while the original protocol journal write completes. */
        val storagePending: Boolean = false,
        /** The current owner stopped and must reload the saved table before accepting commands. */
        val requiresReopen: Boolean = false,
        /**
         * Seats whose device must run once before this device can start a payment: it holds no
         * usable signing data from them. Empty when it can, and until the engine reports it.
         */
        val sendWaitingSeats: List<Int> = emptyList(),
        /** Exact transactions the engine observed as sent before the wallet scan listed them. */
        val sentAwaitingActivity: List<String> = emptyList(),
        /** A formed Post-quantum table's own facts; null for every other kind. */
        val postQuantum: RoundtablePostQuantum? = null,
    ) : RoundtableSnapshot {
        /**
         * Observed wallet funds, including unconfirmed change and incoming payments from the
         * same committed snapshot. Excludes immature coinbase outputs. This is a display
         * balance, not a promise that coin selection can fund a payment of this amount.
         */
        val hasSyncedBalance: Boolean
            get() = walletFreshness?.completedAtSeconds != null || walletFreshness?.state == RoundtableWalletSyncState.COMPLETE

        val displayBalanceSats: Long
            get() = confirmedBalanceSats + pendingBalanceSats

        val canRetryWalletUpdates: Boolean
            get() = walletUpdatesUnavailable || backendHealth == RoundtableBackendHealth.UNAVAILABLE

        fun hasObservedPayment(id: String?): Boolean =
            id != null && transactions?.any { it.transactionId == id } == true

        val recentTransactions: List<RoundtableWalletTransaction>
            get() = transactions ?: motions.filter {
                it.paymentDetailsAvailable && it.status.transactionId != null &&
                    it.status.phase in setOf(RoundtableMotionPhase.BROADCAST, RoundtableMotionPhase.CONFIRMED)
            }.map {
                RoundtableWalletTransaction(requireNotNull(it.status.transactionId), -(it.amountSats + it.feeSats),
                    it.feeSats, false, it.status.phase == RoundtableMotionPhase.CONFIRMED, null,
                    confirmations = it.status.confirmations)
            }.distinctBy { it.transactionId }

        override val pendingWork: RoundtablePendingWork
            get() = nativePendingWork ?: RoundtablePendingWork(
                broadcast = motions.any { it.status.requiresAutomaticProtocolDrive() },
            )
    }
}

/** Observed Bitcoin activity, keyed by exact transaction ID rather than proposal identity. */
@Serializable data class RoundtableWalletTransaction(
    val transactionId: String,
    /** Net balance change; outgoing values include the wallet's fee debit. */
    val balanceChangeSats: Long,
    val feeSats: Long?,
    val selfTransfer: Boolean,
    val confirmed: Boolean,
    val timestampSeconds: Long?,
    /** Depth from the same wallet chain snapshot; null when the exact count is unavailable. */
    val confirmations: Int? = null,
    val selfTransferSats: Long? = null,
    val firstSeenSeconds: Long? = null,
    val recipientAddress: String? = null,
)

@Serializable sealed interface RoundtableAction {
    @Serializable data class DeveloperLog(val command: RoundtableDeveloperLogCommand) : RoundtableAction
    @Serializable data class ScanRecoveryWallet(val stopGap: Int) : RoundtableAction

    @Serializable data class OpenTableMenu(val menu: RoundtableTableMenu) : RoundtableAction
    @Serializable data object CloseTableMenu : RoundtableAction
    @Serializable data class SaveRecoveryForUnload(val tableId: String, val revision: Long) : RoundtableAction
    @Serializable data class ConfirmUnload(val tableId: String, val revision: Long) : RoundtableAction
    @Serializable data object ShowTables : RoundtableAction
    @Serializable data class SelectTable(val tableId: String) : RoundtableAction
    @Serializable data class OpenTableMotion(val tableId: String, val motionId: String) : RoundtableAction
    /** Binds a visible callback to the engine that produced its facts, including delayed taps. */
    @Serializable data class ForTable(val tableId: String, val action: RoundtableAction) : RoundtableAction
    @Serializable data object RetryOpenTable : RoundtableAction

    @Serializable data object BackToWelcome : RoundtableAction

    @Serializable data object ResumeTable : RoundtableAction

    @Serializable data object RetryFormation : RoundtableAction
    @Serializable data class ApproveFormation(val candidateId: String) : RoundtableAction
    @Serializable data object RejectFormation : RoundtableAction

    /** Welcome's "Start a table": opens the create screen, creates nothing. */
    @Serializable data object StartTable : RoundtableAction
    /** Welcome's "Join a table": opens the join screen, opens nothing. */
    @Serializable data object JoinTable : RoundtableAction
    /** Welcome's "Restore": opens the restore screen, restores nothing. */
    @Serializable data object OpenRestore : RoundtableAction
    /** Restore screen's Choose: asks the host for a `.table` recovery file. */
    @Serializable data object PickRestoreFile : RoundtableAction
    @Serializable data class EditRestoreWords(val words: String) : RoundtableAction
    @Serializable data object SubmitRestore : RoundtableAction

    @Serializable data class ClearMatchedRestoreFile(val tableId: String, val revision: Long) : RoundtableAction
    @Serializable data object CancelRestore : RoundtableAction
    @Serializable data object RevealRecoveryWords : RoundtableAction
    @Serializable data object ConfirmRecoveryWords : RoundtableAction
    @Serializable data object SaveRecoveryFile : RoundtableAction
    @Serializable data object CopyRecoveryDescriptor : RoundtableAction
    @Serializable data object OpenFormedWallet : RoundtableAction
    @Serializable data object ReexportRecoveryKit : RoundtableAction
    @Serializable data object RevealSettingsSeed : RoundtableAction
    @Serializable data object ConfirmSettingsSeedReveal : RoundtableAction
    @Serializable data object CloseSettingsSeed : RoundtableAction
    @Serializable data object CopyCoinEscapeDescriptor : RoundtableAction
    /**
     * A Post-quantum table's watch-only export. It reveals every address of the table, so the
     * page sends it only after the person acknowledged that warning.
     */
    @Serializable data class ExportWatchOnly(val acknowledgedWarning: Boolean) : RoundtableAction
    /** The create screen's "Create invitations", with everything the founder chose. */
    @Serializable data class CreateTable(val draft: RoundtableTableDraft) : RoundtableAction
    @Serializable data class EditCreateDraft(val draft: RoundtableTableDraft) : RoundtableAction
    @Serializable data object SubmitCreateTable : RoundtableAction
    @Serializable data class EditInvitationName(val draftKey: String, val name: String) : RoundtableAction

    @Serializable data class ConfigureWalletRelays(val relayUrls: List<String>) : RoundtableAction

    @Serializable data object SelectInvitation : RoundtableAction
    @Serializable data object OpenInvitationScanner : RoundtableAction
    @Serializable data object CloseInvitationScanner : RoundtableAction

    @Serializable data class AcceptInvitation(val reviewId: String, val initialMemberName: String? = null) : RoundtableAction
    @Serializable data class RejectInvitation(val reviewId: String) : RoundtableAction
    @Serializable data class CloseInvitation(val reviewId: String) : RoundtableAction
    @Serializable data class DismissCancellation(val contextFingerprint: String) : RoundtableAction
    @Serializable data class StartNewTable(val contextFingerprint: String) : RoundtableAction
    @Serializable data class ViewCancellation(val contextFingerprint: String) : RoundtableAction
    @Serializable data class RetryCancellation(val contextFingerprint: String) : RoundtableAction

    @Serializable data class ShareInvitation(val seatNumber: Int) : RoundtableAction
    @Serializable data class OpenInvitationQr(val seatNumber: Int) : RoundtableAction
    @Serializable data object CloseInvitationQr : RoundtableAction
    @Serializable data class MarkInvitationQrShared(val seatNumber: Int) : RoundtableAction

    @Serializable data class SelectTab(val tab: WalletTab) : RoundtableAction

    @Serializable data class OpenWalletPage(val walletId: String, val page: RoundtableWalletPage) : RoundtableAction
    @Serializable data class OpenActivity(val walletId: String, val transactionId: String) : RoundtableAction
    @Serializable data class BackToWallet(val walletId: String) : RoundtableAction
    @Serializable data class ReviewReplacement(val walletId: String, val original: String, val fingerprint: String, val revision: ULong) : RoundtableAction
    @Serializable data class EditSendDraft(val walletId: String, val draft: RoundtableSendDraft, val restoreOperationId: String? = null) : RoundtableAction

    @Serializable data object SyncWallet : RoundtableAction
    @Serializable data object RetryWalletUpdates : RoundtableAction
    /** Re-checks a durable payment-preparation result without creating a new payment. */
    @Serializable data object RetryPreparationRecovery : RoundtableAction

    @Serializable data class PreparePayment(
        val recipient: String,
        val amountSats: Long,
        val feeRateSatsPerVbyte: Long,
        val walletId: String,
        val recoveryParent: String? = null,
    ) : RoundtableAction

    @Serializable data class OpenMotion(val motionId: String) : RoundtableAction

    @Serializable data object CloseMotion : RoundtableAction
    @Serializable data class ResolveLeavePayment(val requestId: Long, val remove: Boolean, val leaveWithDraft: Boolean = false) : RoundtableAction

    @Serializable data class ApproveAndSignMotion(val motionId: String, val acknowledgement: String? = null,
        val authorityFingerprint: String? = null) : RoundtableAction
    @Serializable data class DeclineMotion(val motionId: String, val authorityFingerprint: String) : RoundtableAction
    @Serializable data class DiscardPreparation(val motionId: String, val incarnation: Long) : RoundtableAction
    /** Stop this device's work on a payment nobody finished. Sends nothing; keeps this device's approval. */
    @Serializable data class StopPaymentWork(val motionId: String) : RoundtableAction
    @Serializable data class ResumeMotion(val motionId: String, val acknowledgement: String?, val authorityFingerprint: String) : RoundtableAction
    @Serializable data class AcknowledgeProposalClosures(val highWater: Long) : RoundtableAction
    @Serializable data class LoadProposalOverlaps(val motionId: String, val reset: Boolean = false) : RoundtableAction
    @Serializable data class SelectProposalPreview(val walletId: String, val motionId: String, val index: Int) : RoundtableAction
    @Serializable data object BrowseProposals : RoundtableAction
    @Serializable data object ShowDismissedProposals : RoundtableAction
    @Serializable data object ShowCurrentProposals : RoundtableAction
    @Serializable data class HideProposal(val motionId: String) : RoundtableAction
    @Serializable data class RestoreProposal(val motionId: String) : RoundtableAction
    @Serializable data object CloseProposalBrowser : RoundtableAction
    @Serializable data object LoadMoreProposals : RoundtableAction
    @Serializable data object LoadPreviousProposals : RoundtableAction
    @Serializable data class ProposalBrowserAnchor(val walletId: String, val motionId: String) : RoundtableAction
    @Serializable data object RefreshProposalPage : RoundtableAction

    @Serializable data class CheckSavedSignatures(val motionId: String) : RoundtableAction
    @Serializable data object CheckProposalCommandResult : RoundtableAction
    @Serializable data object RefreshMotions : RoundtableAction
}

sealed interface RoundtableEffect {
    data object OpenInvitationPicker : RoundtableEffect
    /** Host picker for a formed-table recovery archive, sealed or FROST public. Never invitation import. */
    data class OpenRestorePicker(val requestId: Long) : RoundtableEffect
    /**
     * Host save dialog for a formed-table recovery archive, sealed or FROST public. Never invitation export.
     * With [selfCheck] nothing is offered to the person: the host reads the archive back to the engine
     * itself, which is the check a FROST wallet needs before it activates.
     */
    data class SaveRecoveryArchive(
        val tableId: String? = null, val fileName: String, val requestId: Long, val selfCheck: Boolean = false,
    ) : RoundtableEffect
    data class CopyPlainText(val label: String, val text: String) : RoundtableEffect
    /** Host save dialog for a Post-quantum table's watch-only export (`RTBLPQW1`). */
    data class SaveWatchOnly(val tableId: String? = null, val fileName: String) : RoundtableEffect
    /** Native-created immutable diagnostics copy, exported independently of any wallet archive. */
    data class SaveDeveloperLog(val export: RoundtableDeveloperLogExport, val format: RoundtableDeveloperLogFormat) : RoundtableEffect
    data object OpenInvitationScanner : RoundtableEffect
    data object CloseInvitationScanner : RoundtableEffect

    data class ShareInvitation(
        val seatNumber: Int,
        val contextToken: String? = null,
        val tableId: String? = null,
        val tableName: String? = null,
    ) : RoundtableEffect

    /** Requests a stale-guarded host session; it carries no invitation bytes or rendered modules. */
    data class OpenInvitationQr(
        val seatNumber: Int,
        val contextToken: String? = null,
        val tableId: String? = null,
    ) : RoundtableEffect

    /** Releases any host-owned frame buffers/artifacts for the visible founder QR. */
    data object CloseInvitationQr : RoundtableEffect

    /** Records only the explicit local marker; it makes no delivery claim. */
    data class MarkInvitationQrShared(
        val seatNumber: Int,
        val contextToken: String? = null,
        val tableId: String? = null,
    ) : RoundtableEffect
}

sealed interface InvitationAdmission {
    data object Valid : InvitationAdmission

    data class Invalid(val message: String) : InvitationAdmission
}

/** Workspace admission/navigation is independent; everything else acts on visible table facts. */
fun RoundtableAction.tableScoped(): Boolean = when (this) {
    is RoundtableAction.DeveloperLog -> false

    RoundtableAction.CloseInvitationQr -> false
    is RoundtableAction.OpenTableMenu, RoundtableAction.CloseTableMenu, is RoundtableAction.ConfirmUnload, is RoundtableAction.SaveRecoveryForUnload, RoundtableAction.ShowTables, is RoundtableAction.SelectTable, is RoundtableAction.OpenTableMotion, is RoundtableAction.ForTable, RoundtableAction.StartTable, RoundtableAction.JoinTable, RoundtableAction.OpenRestore, RoundtableAction.PickRestoreFile, is RoundtableAction.EditRestoreWords, RoundtableAction.SubmitRestore, RoundtableAction.CancelRestore, is RoundtableAction.ClearMatchedRestoreFile, RoundtableAction.RevealRecoveryWords, RoundtableAction.ConfirmRecoveryWords, RoundtableAction.SaveRecoveryFile, RoundtableAction.CopyRecoveryDescriptor, RoundtableAction.OpenFormedWallet, RoundtableAction.ReexportRecoveryKit, RoundtableAction.RevealSettingsSeed, RoundtableAction.ConfirmSettingsSeedReveal, RoundtableAction.CloseSettingsSeed, RoundtableAction.CopyCoinEscapeDescriptor, RoundtableAction.SelectInvitation, RoundtableAction.OpenInvitationScanner, RoundtableAction.CloseInvitationScanner, is RoundtableAction.CreateTable, is RoundtableAction.EditCreateDraft, RoundtableAction.SubmitCreateTable, is RoundtableAction.EditInvitationName, is RoundtableAction.AcceptInvitation, is RoundtableAction.RejectInvitation, is RoundtableAction.CloseInvitation, is RoundtableAction.DismissCancellation, is RoundtableAction.StartNewTable, is RoundtableAction.ViewCancellation, is RoundtableAction.RetryCancellation -> false
    else -> true
}

/** Shared by the repository scheduler and Android execution owner to prevent lifecycle drift. */
fun RoundtableMotionStatus.requiresAutomaticProtocolDrive(): Boolean = when (phase) {
    RoundtableMotionPhase.APPROVED,
    RoundtableMotionPhase.SIGNING,
    RoundtableMotionPhase.WAITING_FOR_OTHERS,
    RoundtableMotionPhase.FINALIZING,
    RoundtableMotionPhase.BROADCAST,
    -> true
    RoundtableMotionPhase.UNKNOWN,
    RoundtableMotionPhase.REVIEW_REQUIRED,
    RoundtableMotionPhase.CONFIRMED,
    RoundtableMotionPhase.STOPPED_HERE,
    RoundtableMotionPhase.DECLINED_HERE,
    -> false
    RoundtableMotionPhase.CANNOT_COMPLETE -> when (failure) {
        RoundtableMotionFailure.INPUT_ALREADY_SPENT,
        RoundtableMotionFailure.SIGNING_NEEDS_RECONCILIATION,
        -> true
        RoundtableMotionFailure.COMPETING_MOTION,
        RoundtableMotionFailure.INVALID_MOTION,
        null,
        -> false
    }
}
