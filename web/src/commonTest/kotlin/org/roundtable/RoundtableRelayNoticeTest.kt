/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlin.test.Test
import kotlin.test.assertEquals

class RoundtableRelayNoticeTest {
    @Test fun routineRelayWorkStaysOutOfTheTopBar() {
        assertEquals(null, topBarRuntimeNotice("Waiting for relay delivery. Retrying automatically."))
        assertEquals(null, topBarRuntimeNotice("Sending the wallet confirmation"))
        assertEquals(null, topBarRuntimeNotice("The relay refused a publication"))
    }

    @Test fun onlyCatastrophicRelayStatesReachTheTopBar() {
        assertEquals("The Nostr network is unavailable", topBarRuntimeNotice("The Nostr network is unavailable"))
        assertEquals("The relay refused this table", topBarRuntimeNotice("The relay refused this table"))
        assertEquals("The saved table could not be opened", topBarRuntimeNotice("The saved table could not be opened"))
    }

    @Test fun aPartialRelayDropStaysSilent() {
        assertEquals("", AppleProjectionCopy.relayNotice(false, refused = 0, down = 1, count = 3))
        assertEquals("", AppleProjectionCopy.relayNotice(false, refused = 1, down = 0, count = 3))
        assertEquals("", AppleProjectionCopy.relayNotice(false, refused = 1, down = 1, count = 3))
    }

    @Test fun aTotalOutageIsTheOnlyRelayWarning() {
        assertEquals("The Nostr network is unavailable", AppleProjectionCopy.relayNotice(false, refused = 0, down = 3, count = 3))
        assertEquals("The Nostr network is unavailable", AppleProjectionCopy.relayNotice(false, refused = 1, down = 2, count = 3))
        assertEquals("The relay refused this table", AppleProjectionCopy.relayNotice(false, refused = 3, down = 0, count = 3))
        assertEquals("", AppleProjectionCopy.relayNotice(true, refused = 0, down = 0, count = 3))
        assertEquals("", AppleProjectionCopy.relayNotice(false, refused = 0, down = 1, count = 0))
    }

    @Test fun pendingPublicationStaysSilent() {
        assertEquals(
            "",
            AppleProjectionCopy.relayNotice(
                false, refused = 1, down = 0, count = 3,
                publicationPending = true, retryAt = 1234L,
            ),
        )
    }
}
