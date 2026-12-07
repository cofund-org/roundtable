/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.web

import kotlin.test.Test
import kotlin.test.assertEquals

class PageNetworkRecoveryTest {
    private class Page(initiallyOnline: Boolean, var ready: Boolean = true) {
        var hints = 0
        val network = PageNetworkRecovery(initiallyOnline, { ready }, { hints++ })
    }

    @Test fun startupOnlineAndTabSwitchesSendNothing() {
        val page = Page(initiallyOnline = true)
        repeat(3) {
            page.ready = false
            page.network.forwardIfReady()
            page.network.online()
            page.ready = true
            page.network.forwardIfReady()
            page.network.online()
        }
        assertEquals(0, page.hints)
    }

    @Test fun eachOfflinePeriodForwardsOnlyItsFirstReturn() {
        val page = Page(initiallyOnline = false)
        page.network.forwardIfReady()
        assertEquals(0, page.hints)
        page.network.online()
        page.network.online()
        page.network.forwardIfReady()
        assertEquals(1, page.hints)
        page.network.offline()
        page.network.offline()
        assertEquals(1, page.hints)
        page.network.online()
        page.network.online()
        assertEquals(2, page.hints)
    }

    @Test fun reconnectsBeforeTheOwnerCanReceiveCoalesce() {
        val page = Page(initiallyOnline = true, ready = false)
        repeat(3) {
            page.network.offline()
            page.network.online()
            page.network.forwardIfReady()
        }
        assertEquals(0, page.hints)
        page.ready = true
        page.network.forwardIfReady()
        page.network.forwardIfReady()
        page.network.online()
        assertEquals(1, page.hints)
    }

    @Test fun goingOfflineAgainCancelsThePendingReturn() {
        val page = Page(initiallyOnline = false, ready = false)
        page.network.online()
        page.network.offline()
        page.ready = true
        page.network.forwardIfReady()
        assertEquals(0, page.hints)
        page.network.online()
        assertEquals(1, page.hints)
    }
}
