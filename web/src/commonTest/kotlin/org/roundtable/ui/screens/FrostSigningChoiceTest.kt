package org.roundtable.ui.screens

import kotlin.test.*
import org.roundtable.*
import org.roundtable.ui.screens.wallet.frostStatusLabel

/** FROST uses payment approval; protocol groups are automatic. */
class FrostSigningChoiceTest {
    private fun status(state: String) = RoundtableFrostStatus(state,
        true, false, false, false, false, 0, 0)

    @Test fun reviewAndRecoveryDoNotAskForAGroupOrAnotherApproval() {
        assertEquals("Review payment", frostStatusLabel(status("needs_approval")))
        assertEquals("This device’s signing data is unavailable", frostStatusLabel(status("needs_unlock")))
    }

    @Test fun savedApprovalDoesNotClaimThePaymentIsComplete() {
        assertEquals("Preparing signatures", frostStatusLabel(status("preparing")))
        assertEquals("Waiting for signing data", frostStatusLabel(status("waiting_for_nonces")))
        assertEquals("Signed payment needs recovery", frostStatusLabel(status("completion_unavailable")))
        assertEquals("Waiting for signatures", frostStatusLabel(status("waiting_for_signatures")))
        assertEquals("Ready to broadcast", frostStatusLabel(status("complete")))
    }
}
