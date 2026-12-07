/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/** Data for the actual shared cards/detail/actions; no separate prototype implementation. */
object RoundtableTallyFixtures {
    val states = listOf("checking", "supply", "unavailable", "ready", "same", "review", "paused", "preparing", "saved", "sharing", "delivery_pending", "delivery_paused", "relay_acknowledged", "mark_preview",
        "waiting", "retired", "expired", "unknown", "recovery", "checking_saved", "no_result", "incomplete", "late", "complete", "replacement_ready")
    val names = listOf("musig2", "frost").flatMap { scheme -> states.flatMap { state ->
        listOf("tally_live_${scheme}_$state", "tally_live_${scheme}_${state}_wallet")
    } }
    fun snapshot(name: String, network: String): RoundtableSnapshot.Wallet {
        require(name in names)
        val frost = name.startsWith("tally_live_frost_")
        val state = name.removePrefix(if (frost) "tally_live_frost_" else "tally_live_musig2_").removeSuffix("_wallet")
        val original = RoundtablePreviewFixtures.snapshot("musig2_review", network) as RoundtableSnapshot.Wallet
        val draft = state in setOf("checking", "supply", "unavailable", "ready", "same")
        // Another member's proposal this member has not approved yet.
        val review = state == "review"
        val blocked = state in setOf("retired", "expired", "recovery", "no_result", "incomplete", "checking_saved", "replacement_ready")
        val acknowledged = state == "relay_acknowledged"
        val delivery = if (acknowledged || state in setOf("delivery_pending", "delivery_paused")) RoundtablePaymentDelivery(
            RoundtablePaymentDeliveryKind.CONTRIBUTION,
            if (acknowledged) RoundtablePaymentDeliveryPhase.SHARED else RoundtablePaymentDeliveryPhase.SHARING,
            relayCount = 3, minimumAcknowledgedRelays = if (acknowledged) 2 else 0,
            requiredMessages = 1, handedOffMessages = if (acknowledged) 1 else 0,
            workActive = state == "delivery_pending",
        ) else null
        val unknown = state == "unknown" || delivery?.phase == RoundtablePaymentDeliveryPhase.SHARING
        val complete = state == "complete"
        val preparing = state == "preparing"
        val work = when {
            draft -> RoundtableTallyWorkState.UNBOUND
            complete -> RoundtableTallyWorkState.CONTRIBUTIONS_COMPLETE
            blocked -> RoundtableTallyWorkState.BLOCKED
            unknown -> RoundtableTallyWorkState.UNKNOWN
            else -> RoundtableTallyWorkState.PENDING
        }
        val markPreview = state == "mark_preview"
        val fiveSeatPreview = frost && markPreview
        val signatures = when { complete -> 3; state == "late" || fiveSeatPreview -> 2; draft || preparing -> 0; else -> 1 }
        val verified = when (signatures) { 3 -> 7u; 2 -> 5u; 1 -> if (delivery != null || state in setOf("saved", "sharing", "waiting")) 1u else 4u; else -> 0u }
        val shownSeats = 7u
        val shownVerified = when {
            fiveSeatPreview -> 0b00101u
            markPreview -> 0b00010u
            else -> verified
        }
        val groups = listOf(RoundtableTallyGroup(shownSeats, shownVerified, if (blocked) 2u else 0u, if (unknown) 2u else 0u)) +
            if (fiveSeatPreview) listOf(RoundtableTallyGroup(0b11001u, 0b10001u, 0u, 0u)) else emptyList()
        val reason = when (state) {
            "expired" -> RoundtableTallyReason.EXPIRED
            "recovery" -> RoundtableTallyReason.CONTINUITY_LOST
            "unknown", "delivery_pending", "delivery_paused" -> RoundtableTallyReason.EVIDENCE_MISSING
            else -> RoundtableTallyReason.RETIRED
        }
        val t = RoundtableTallyStatus(
            revision = 1u, projectionPending = false,
            draft = if (!draft) null else when (state) {
                "ready" -> RoundtableTallyReadiness.READY
                "supply", "same" -> RoundtableTallyReadiness.INSUFFICIENT_SUPPLY
                "unavailable" -> RoundtableTallyReadiness.EVIDENCE_UNAVAILABLE
                else -> RoundtableTallyReadiness.CHECKING
            }, work = work, approved = !draft && !review, prepared = !draft && !review,
            draftWaitingSeats = if (state in setOf("supply", "unavailable", "same")) listOf(2) else emptyList(),
            signatureSaved = fiveSeatPreview || delivery != null || state in setOf("saved", "sharing", "waiting", "late", "complete"),
            signatureQueued = fiveSeatPreview || delivery != null || state in setOf("sharing", "waiting", "late", "complete"),
            signatureAccepted = fiveSeatPreview || acknowledged || state in setOf("waiting", "late", "complete"), completionKnown = complete,
            inputs = 2, threshold = 3, displayManifest = if (draft) null else "a".repeat(64),
            displayGroup = if (draft) null else shownSeats, signatures = signatures,
            canReviewReplacement = state == "replacement_ready",
            canApprove = state == "ready" || review, canCheckSavedSignatures = !draft && !complete,
            sessions = if (draft) emptyList() else listOf(RoundtableTallySession("a".repeat(64), 1, work,
                groups,
                listOf(RoundtableTallyAuthor(2, blocked, unknown, if (blocked || unknown) listOf(reason) else emptyList())))),
            repair = RoundtableTallyRepairStatus(when (state) {
                "checking_saved" -> RoundtableTallyRepairState.READING
                "no_result" -> RoundtableTallyRepairState.FINISHED
                "incomplete" -> RoundtableTallyRepairState.INCOMPLETE
                else -> RoundtableTallyRepairState.NOT_REQUESTED
            }),
        )
        val motion = original.motions.first().let { it.copy(
            direction = if (draft || fiveSeatPreview) RoundtableMotionDirection.PROPOSED_BY_YOU else it.direction,
            status = it.status.copy(tally = t, signaturesCollected = signatures, signaturesRequired = 3,
                signedByThisDevice = t.signatureSaved, musig2 = if (frost) null else it.status.musig2,
                frost = if (frost) RoundtableFrostStatus("waiting_for_signatures", t.approved, true, t.signatureSaved, false, true, 3, signatures) else null),
            canApproveAndSign = t.canApprove, isPrivateDraft = draft, needsReview = draft || review,
            proposerSeat = if (draft || fiveSeatPreview) 1 else 2,
            localDelivery = delivery,
        ) }
        // The same amount to the same address, proposed by seat 2 and naming the same coins.
        val twin = motion.copy(id = "b".repeat(64), direction = RoundtableMotionDirection.PROPOSED_BY_ANOTHER_MEMBER, isPrivateDraft = false,
            proposerSeat = 2, canApproveAndSign = true, needsReview = true,
            status = motion.status.copy(signaturesCollected = 1, tally = t.copy(draft = null, work = RoundtableTallyWorkState.PENDING,
                canApprove = true, signatures = 1, displayManifest = "b".repeat(64), displayGroup = 7u, draftWaitingSeats = emptyList(),
                sessions = listOf(RoundtableTallySession("b".repeat(64), 2, RoundtableTallyWorkState.PENDING,
                    listOf(RoundtableTallyGroup(7u, 2u, 0u, 0u)), emptyList())))))
        val detail = original.selectedMotion!!.copy(summary = motion, canDiscard = draft, canDecline = !draft, delivery = delivery,
            overlapCount = if (state == "same") 1 else 0, overlaps = if (state == "same") listOf(twin) else emptyList(),
            members = (1..3).map { RoundtableProposalMemberDecision(it,
                if (verified and (1u shl (it - 1)) != 0u) RoundtableOwnContribution.COMPLETE else RoundtableOwnContribution.NONE, false) })
        return original.copy(walletType = if (frost) RoundtableWalletType.FROST else RoundtableWalletType.MUSIG2,
            threshold = 3, participantCount = if (frost) 5 else 3,
            memberSeats = (1..if (frost) 5 else 3).map { seat ->
                // A name this device holds for the seat, as well as the key it identifies it by.
                val name = listOf("Alex", "Alice", "Ben", "Clara", "Dan")[seat - 1]
                RoundtableMemberSeat(seat, sealPublic = name, name = name) },
            mySeatNumber = 1,
            // The table cannot start a payment from this device until seat 2's device has run.
            sendWaitingSeats = if (state == "paused") listOf(2) else emptyList(),
            motions = if (state == "paused") emptyList() else if (state == "same") listOf(motion, twin) else listOf(motion), selectedMotion = if (name.endsWith("_wallet")) null else detail)
    }
}
